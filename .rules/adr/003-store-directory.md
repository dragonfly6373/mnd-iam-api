# ADR-003: Store Directory (How IAM Validates Store Ids)

**Status:** APPROVED (2026-11-20)
**Date:** 2026-11-20
**Scope:** `rbac` domain (store-scoped roles and grants); the store-api integration contract
**Inputs:** [extraction plan](../plans/iam-sso-extraction-plan.md) decision P1; [E01-T03 brief](../tasks/completed/E01-T03-store-directory.md); store-api source at `d2e6085` (read-only)
**Related ADRs:** [ADR-001](001-stack-and-extraction-model.md) D15, D17 (PostgreSQL only, outbox), D21 (strangler; store-api write master until parity)
**Related tasks:** E01-T03 (this), E02-T01 (store roles), E03-T06/E03-T08 (machine clients, REST chain), E07-T01 (store-api proposal), E07-T02 (data copy), E07-T05 (write-master switch)

---

## 1. Problem

IAM roles are per store (`store_role.store_id`, a scalar reference without a foreign key). The source validates that reference in-process through the port `IamStoreDirectory.isActiveStore(storeId)`: "true only for an existing, non-deleted store; blank ids are never active". storeconfig implements it with one read of its `store` table. Checked on 2026-11-20:

- **Callers in the source:** only two, and both write or startup paths. `StoreRoleProvisioningService.provisionDefaultRoles` (`404` for an inactive store) and `StoreRbacStartupVerifier` (operator bootstrap entries checked at startup). No request-authentication path calls it.
- **No store-api endpoint answers this for a service.** `GET /stores/{storeId}` admits only staff who are members of the store, and API keys get `403` at the route. `GET /store-context/{storeId}` needs a publishable key bound to a channel. `GET /stores/{id}/reservation-policy` (secret key) has other semantics.
- **Dependency direction.** store-api, like every client, depends on IAM for tokens. If IAM called store-api, the two services would depend on each other. IAM's startup verifier would then need store-api, and store-api's sign-in needs IAM.
- **Timing.** Under ADR-001 D21 and plan P7, store-api stays the write master for IAM data until parity (M4). Until then it creates store roles itself, so this port carries production traffic only after the write-master switch.

## 2. Decisions

**D0. Call direction (the user's rule, 2026-11-20): "iam-api do not call to any other api. store-api must call to iam-api."** `mnd-iam-api` makes no calls to other mnd services: store-api and every other mnd service call `mnd-iam-api`, never the reverse. What IAM needs from them arrives by their calls, pushes, or the data copy. Scope: mnd services. External identity providers (Google, Apple, Facebook, Zalo; ADR-001 D18) and the Zalo ZNS OTP channel (ADR-001 D20) are not mnd services, and IAM still calls them.


| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | Where the truth about stores is read | **A.** IAM calls a new store-api endpoint per check, with a short cache, and fails closed when store-api is down. **B.** IAM keeps a local **store directory** table. store-api pushes store lifecycle changes to it (created, deactivated, reactivated) through its existing database outbox with scheduled retry, to an IAM machine endpoint. The initial content comes from the E07-T02 data copy. **C.** No validation: accept any non-blank store id. | **B.** No runtime dependency from IAM on store-api, so no cycle and no startup ordering. The check stays a local, lock-free read, like the source. It fails closed for unknown or deactivated stores. It uses infrastructure store-api already has (outbox and retry), and IAM adds nothing beyond ADR-001. A creates the cycle and makes role writes depend on store-api's availability. C loses the source's guarantee. |
| D2 | Table | `store_directory (store_id text PK, status text CHECK IN ('active','deactivated'), source_changed_at timestamptz NOT NULL, created_at, updated_at)`. No soft delete: a deactivated store is a status. | Adopted with B. |
| D3 | Applying pushes | Idempotent and ordered. A change applies only if its `source_changed_at` is later than the stored one; an older or equal change is ignored and logged at `INFO`. Delivery is at least once (store-api retries), so replays are no-ops. | Adopted with B. |
| D4 | Contract in IAM | Port `StoreDirectory.isActiveStore(storeId)`, same semantics as the source (blank → false). It is owned by `rbac`, the consumer. `StoreDirectoryContract.applyChange(storeId, status, sourceChangedAt)` is used by the future machine endpoint and by the data copy. | Adopted with B. |
| D5 | The machine endpoint | `PUT /system/store-directory/{storeId}` with body `{status, changedAt}`, for the store-api machine client only (client credentials, E03-T06; REST chain, E03-T08). It is built with those tasks, not in E01-T03. | Adopted with B. |
| D6 | Store creation and role provisioning | When store-api asks IAM to provision a store's default roles (E02-T01), the same request also registers the store as active (D3 ordering applies), so creation needs no separate push before provisioning. | Adopted with B. |
| D7 | Clock skew | A change whose `changedAt` is more than 5 minutes ahead of IAM's clock is rejected (`400`). Otherwise one push with a wrong clock would make every later, correct push look stale, and the store's status would be stuck. | Adopted (added by E01-T03). |

## 3. Consequences

- **E01-T03** delivers migration `V007__store_directory.sql`, the `rbac` port and service, and PostgreSQL tests: unknown, active, and deactivated stores; ordering; replay; concurrency of two pushes.
- **E02-T01** provisions default roles through this port and registers the store (D6).
- **E07-T01 (store-api proposal)** gains an item: store-api emits store lifecycle events to IAM through its outbox. Not implemented here.
- **E07-T02** copies the store ids and statuses into `store_directory`.
- **Logging:** a status change is `NOTICE` on `audit.rbac.store_directory`; an ignored stale change is `INFO`; a check is `DEBUG`. Store ids are opaque and logged through `LogSafe.id`.
- **Consistency:** the directory can lag store-api by the outbox delivery delay. A store deactivated in store-api can still get role writes in IAM until its push arrives; store-api already rejects that store's own operations.

## 4. Open Questions

- **Q1 (answered):** D1-B, under D0.

## 5. Approval Record

- **2026-11-20:** approved by the user: "iam-api do not call to any other api. store-api must call to iam-api". This chooses D1-B and sets D0 as a standing rule for every later design. D2–D6 as written. E01-T03 added D7 (a guard against future timestamps) during implementation; see §2.

## 6. Rejected Alternatives

- **D1-A, IAM calls a store-api endpoint:** violates D0, makes the two services depend on each other (including at IAM startup), and makes role writes depend on store-api being up. It also needed a new store-api endpoint and credential.
- **D1-C, no validation:** loses the source's guarantee that roles exist only for active stores.
