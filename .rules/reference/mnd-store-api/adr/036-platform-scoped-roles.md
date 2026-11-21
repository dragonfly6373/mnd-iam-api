# ADR-036: Platform-Scoped Roles and Permissions (Person-Based)

**Status:** APPROVED (2026-11-14), **not implemented**. Proposed 2026-11-13. The user decided D1 (platform access is person-based through IAM, not secret API keys). On 2026-11-14 the user confirmed D2–D10 as recommended.
**Date:** 2026-11-13
**Scope:** `com.mnd.store.modules.iam`. Resolves [ADR-028](028-store-scoped-rbac.md) Q3 ("platform administration is deferred") **for platform roles and permissions only**. A store-creation flow and the full `/system/*` Super Admin surface of [ADR-025](025-multi-tenant-architecture-unified-identity.md) remain separate work (E11).
**First consumer:** feedback phase 2 platform channels ([ADR-035](035-feedback-surveys-ideas-audiences.md)). E11 (system admin web app) is expected to reuse it.
**Related ADRs:** [ADR-028](028-store-scoped-rbac.md), [ADR-025](025-multi-tenant-architecture-unified-identity.md), [ADR-029](029-zalo-otp-verification-step-up.md), [ADR-033](033-gcp-audit-stream-label.md)
**Planned task:** E02-T15 (tracked from the [master index](../tasks/README.md), because the IAM epic is archived)

---

## 1. Problem

Every permission today is per store (`StorePermission`, ADR-028). Secret API keys can call admin endpoints, but a key is not a person, so its actions cannot be attributed. ADR-025 names a "Super Admin" for `/system/*` but defines no model, and ADR-028 Q3 deferred it. Feedback phase 2 needs people on the platform team to read customer and merchant feedback addressed to the platform and to act on it with an audit trail.

## 2. Decisions

| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | Who is a platform actor? | **A.** An IAM user (auth identity) holding a platform role. **B.** A secret API key. | **A (decided by the user).** |
| D2 | Permissions | **A.** A code-defined, append-only `PlatformPermission` enum, separate from `StorePermission`. **B.** Reuse `StorePermission` with a sentinel store ID. | **A.** A sentinel store would let a store-level escalation bug become a platform escalation. |
| D3 | Roles and assignments | **A.** New tables `platform_role`, `platform_role_permission`, and `platform_role_assignment(user_id, platform_role_id)`. **B.** Reuse V001 `user_rbac_role`. | **A.** ADR-028 §3.3 defines `user_rbac_role.rbac_role_id` as a `store_role.id`, and the store is derived from it. Mixing platform role IDs into it would break that rule. |
| D4 | Default roles | **A.** Code templates `platform-admin` (all platform permissions) and `platform-feedback-analyst` (the two feedback permissions), created idempotently at startup. **B.** No defaults. | **A.** Same pattern as ADR-028 §3.4. |
| D5 | First platform admin | **A.** `iam.rbac.bootstrap.platform-admins` (a list of auth identity IDs), applied idempotently at startup, each grant audited. Startup fails with an `ERROR` line on an unknown or deleted identity. **B.** A manual SQL insert. | **A.** Same pattern as `iam.rbac.bootstrap.store-owners`, and a manual insert would bypass the audit. |
| D6 | Strength of authentication | **A.** Platform permissions are effective only for identities with an active MFA factor. Granting or revoking a platform role requires a fresh step-up proof (ADR-029). **B.** No extra requirement. | **A.** A platform role reads every store's and every customer's platform feedback. A stolen password alone should not unlock that. |
| D7 | Escalation guards | **A.** As ADR-028 §3.6: a grant needs `platform.roles.grant`, and only for permissions the actor holds. The platform must always keep one active holder of `platform.roles.manage` (`409` otherwise). Changes take effect on the next request. **B.** No guards. | **A.** |
| D8 | Principal and contract | **A.** `IamSecurityPrincipal` gains `platformPermissions: Set<PlatformPermission>`, resolved per request. `IamSecurityContract.requirePlatformPermission(principal, permission)` returns `403` when missing, for API-key principals, and when D6 is not met. **B.** A separate principal type. | **A.** One principal keeps every consumer's resolver unchanged. |
| D9 | API and routes | **A.** `GET /system/iam/platform-roles`, `POST /system/iam/platform-roles/{roleId}/assignments`, `DELETE /system/iam/platform-roles/{roleId}/assignments/{userId}`, all requiring `IAM_AUTHENTICATED`, with the service checking permissions. Creating custom platform roles waits for E11. **B.** Full CRUD now. | **A.** It aligns with ADR-025's `/system/*` prefix, and assigning the defaults is enough for the first consumer. |
| D10 | Audit | **A.** Every grant, revoke, and bootstrap grant writes `NOTICE` on `audit.iam.platform_role`: `platform_role.granted roleCode= userId= actor=` and `platform_role.revoked …`. A denied platform check writes `WARNING` `iam.platform_permission.denied permission=`. **B.** Ordinary logs. | **A.** Per CONTEXT §1 and ADR-033 (audit stream). |

## 3. Initial Permission Catalog

| Code | Grants |
|---|---|
| `platform.roles.manage` | Change platform roles' permissions (used once custom roles exist) |
| `platform.roles.grant` | Assign and revoke platform roles |
| `platform.feedback.surveys.manage` | Create, publish, and close platform surveys and read their results (ADR-035) |
| `platform.feedback.ideas.manage` | Read platform ideas, reply, change status, and mark ideas public (ADR-035) |

Codes are append-only. A stored unknown code fails startup, as in ADR-028 decision 5.

## 4. Consequences

- A forward migration (next free version) adds the three tables. Nothing else in IAM's schema changes.
- `IamSecurityPrincipal` grows by one field. The per-request permission query gains one join, which needs a measurement in E02-T15.
- The IAM SAD gains a platform-roles section as part of E02-T15.
- ADR-025's Super Admin row stays a forward reference. E11 will define which `/system/*` endpoints need which platform permissions.

## 5. Alternatives Considered

- **Secret API keys:** rejected by the user (D1).
- **A sentinel "platform store" inside the store-role model:** rejected (D2, D3).
- **Platform roles from an external identity provider** (for example, Google Workspace groups): more moving parts and an external dependency. It could be reconsidered if staff SSO is adopted.
