# ADR-028: Store-Scoped Roles and Permissions

**Status:** APPROVED (2026-11-10). Decisions 1–5 user-directed; §7 resolutions user-approved.  
**Date:** 2026-11-10  
**Epics:** E02 (IAM); affects E06 (store configuration), E03/E06 customer groups, E09 fulfillment  
**Related ADRs:** [ADR-002: IAM Module](./002-E02-IAM-Module-Architecture.md), [ADR-025: Multi-Tenant Architecture](./025-multi-tenant-architecture-unified-identity.md), [ADR-017: Marketplace Unification (pending)](./017-marketplace-architecture-unification.md)  
**Related Tasks:** [E02-T09: Store-scoped roles and permissions](../tasks/completed/E02-T09-role-authorization-provider.md); prerequisites for its phase 3: [E06-T07: Store-scope customer groups](../tasks/completed/E06-T07-customer-group-store-scope.md), [E08-T07: Snapshot the store on orders](../tasks/08-orders.md)

---

## 1. Problem

No component implements `RoleAuthorizationContract`, so invitations return `503` and no role can be granted through the API (IAM spec §14 #2). Role-gated features (customer-group administration; warehouse, self-delivery, and risk-clearance fulfillment) only work after manual inserts into `user_rbac_role`.

The approved sources disagree on where roles live:
- IAM spec §3.2 forbids a role catalog and tenant grants.
- ADR-025 (approved) says IAM owns named roles scoped by `X-Store-Id`.
- ADR-017 (pending) proposes `merchant_user_roles`.
- The V001 schema stores only global, opaque `user_rbac_role(user_id, rbac_role_id)` rows.

## 2. Decisions (user-directed)

1. **Roles are defined per store by the store's administrators** and are made of permissions.
2. **Every new store gets a set of default roles.** They are ordinary per-store rows, so the store may edit or delete them.
3. **A user may hold many store roles**, in one store or across stores.
4. **The first administrator of a store receives default roles** with enough permission to create roles and grant roles to employees.
5. **Misconfigured role or permission references fail startup** and write an `ERROR` log entry that names the offending value and its source.

## 3. Model

### 3.1 Permissions: a code-defined catalog
Code enforces permissions, so they are **not** data. IAM defines them as an enum of stable string codes. The initial set covers the existing role-gated consumers:

| Code | Grants |
| --- | --- |
| `store.roles.manage` | Create, update, and delete roles in the store, and change their permissions |
| `store.roles.grant` | Assign and revoke store roles; issue store invitations |
| `customer.groups.manage` | Administration of the store's customer groups |
| `fulfillment.warehouse` | Warehouse fulfillment actions |
| `fulfillment.self_delivery` | Self-delivery driver actions |
| `fulfillment.risk_clearance` | Risk review and clearance |

Codes are **append-only**. Removing or renaming a code requires a forward migration that rewrites stored rows, because stored unknown codes fail startup (decision 5).

### 3.2 Roles: per-store data owned by IAM
A new forward migration, `V028__store_scoped_roles.sql`, adds:
- `store_role(id text PK, store_id text NOT NULL, code text NOT NULL, name text NOT NULL, description text, created_by text, created_at, updated_at, deleted_at)`, with a unique `(store_id, code)` index for active rows.
- `store_role_permission(store_role_id text NOT NULL REFERENCES store_role(id), permission text NOT NULL, created_at, deleted_at)`, with primary key `(store_role_id, permission)`.

`store_id` is a scalar reference to storeconfig's `store`. Following the module boundary rule it has no FK, and IAM validates it through a storeconfig contract.

### 3.3 Assignments: reuse the V001 tables unchanged
- `user_rbac_role.rbac_role_id` and `invite_rbac_role.rbac_role_id` hold a `store_role.id`. The store is derived from the role, so V001 needs no schema change.
- One user can hold many rows: many roles in one store, and roles in many stores (decision 3).
- A single invitation may carry roles from one store only.

### 3.4 Default roles and the first administrator
- IAM exposes `StoreRoleProvisioningContract.provisionDefaultRoles(storeId, ownerAuthIdentityId)`. It is idempotent: it creates the default roles if they are missing and grants `owner` to the given identity.
- Default role templates are defined in code:

  | Role | Permissions |
  | --- | --- |
  | `owner` | all permissions |
  | `manager` | `store.roles.grant`, `customer.groups.manage`, `fulfillment.*` |
  | `warehouse` | `fulfillment.warehouse` |
  | `driver` | `fulfillment.self_delivery` |
  | `risk-reviewer` | `fulfillment.risk_clearance` |

  Each store gets its own copies, which it can edit (decision 2).
- No store-creation API exists today. Existing stores are provisioned at startup from `iam.rbac.bootstrap.store-owners` (a list of `storeId:authIdentityId`). Applying it is idempotent, and each grant is written to the audit log. A future store-creation flow must call the provisioning contract in the same transaction.

### 3.5 Authorization contract
- `IamSecurityPrincipal` gains `storePermissions: Map<storeId, Set<permission>>`, resolved on each request with one read-only join. API-key principals carry none (E02-T08 rule).
- New `IamSecurityContract.requirePermission(principal, storeId, permission)`. It returns `403` for missing permissions and for API-key principals.
- `requireAnyRole` and the opaque `activeRoleIds` are removed once the consumers below are migrated.
- `RoleAuthorizationContract` is implemented by IAM itself on this model, which re-enables invitations.

### 3.6 Escalation guards
1. Creating or updating a role may include only permissions the actor holds in that store.
2. Granting a role requires `store.roles.grant`, and the role's permissions must be a subset of the actor's permissions in that store.
3. **Last-owner protection:** a store must always keep at least one active user holding `store.roles.manage`. A revoke, role deletion, or permission removal that would break this is rejected with `409`.
4. Role and permission changes take effect on the next request, because permissions are resolved per request.

### 3.7 Startup validation (decision 5)
Startup fails with an `ERROR` log entry when any of these occurs:
- A default-role template references an unknown permission code.
- A `iam.rbac.bootstrap.store-owners` entry is malformed, names an unknown store, or names an unknown or deleted identity.
- A stored `store_role_permission.permission` is not in the code catalog.
- The obsolete properties `customer.authorization.group-admin-role-ids` or `oms.fulfillment.{warehouse,self-delivery,risk-clearance}-role-ids` are still set. Their replacement is a permission check, so a leftover value signals a stale deployment.

## 4. Consumer Migration

| Consumer | Today | After |
| --- | --- | --- |
| `CustomerAuthorizationService.requireGroupAdministrator` | `requireAnyRole` + `customer.authorization.group-admin-role-ids` | `requirePermission(principal, group.storeId, customer.groups.manage)`; the store comes from `customer_group.store_id` (E06-T07) |
| `FulfillmentAuthorizationService.require{Warehouse,SelfDelivery}Actor`, `requireRiskReviewer` | `requireAnyRole` + `oms.fulfillment.*-role-ids` | `requirePermission(principal, order.storeId, fulfillment.*)`; the store comes from `order.store_id` (E08-T07) |

## 5. What This Supersedes
- **IAM spec §3.2 RBAC boundary:** the "no role catalog / no tenant grants" clause is replaced by §3 of this ADR. Role IDs stay opaque to consumers, which check permissions only.
- **ADR-025:** consistent with "IAM owns roles, modules own access rules". The role names in ADR-025's matrix become default templates, not fixed global roles.
- **ADR-017 Layer 1 RBAC (`merchant_user_roles`):** superseded for RBAC. If ADR-017 is revised for approval, it must adopt this model with merchant = store instead of adding a second role system (Q4 resolution).

## 6. Consequences
- **Positive:**
  - Unblocks invitations and every role-gated feature without manual SQL.
  - Each store manages its own staff.
  - V001 assignment tables are reused unchanged.
  - Consumers depend on stable permission codes, not deployment-specific role IDs.
- **Negative:**
  - A new migration and a role-management API are needed.
  - Each request costs one permission-resolution query (bounded, read-only, consistent with E02-T10).
  - Two consumers need a store context they do not have today. E06-T07 and E08-T07 add it.
  - Removing a permission code requires a data migration.

## 7. Resolutions (user-approved 2026-11-10)
- **Q1. Customer groups become store-scoped.** A forward migration in the customer module adds `customer_group.store_id`. Groups are managed with the store's `customer.groups.manage` permission. Owned by the customer module: [E06-T07](../tasks/completed/E06-T07-customer-group-store-scope.md).
- **Q2. Orders record their store.** A forward migration in OMS adds `order.store_id`. It is snapshotted from the cart at order creation (`OrderCreationService` already receives `snapshot.storeId()`) and backfilled for existing orders through `order_cart` → `cart.store_id`. Owned by OMS: [E08-T07](../tasks/08-orders.md).
- **Q3. Platform administration is deferred.** There are no platform (Super Admin) roles in this ADR. Until a store-creation flow exists, `iam.rbac.bootstrap.store-owners` is the only way to appoint a store's first owner. A future store-creation flow must call `StoreRoleProvisioningContract` in the same transaction.
- **Q4. ADR-017 adopts this model.** Merchant = store for RBAC; ADR-017 must not add `merchant_user_roles` as a second role system.

## 8. Implementation Outline (E02-T09, phased)
1. V028 migration, permission enum, `store_role` entities and repositories, startup validation, and provisioning with bootstrap.
2. Role management and grant API with escalation guards and last-owner protection; implement `RoleAuthorizationContract` and re-enable invitations.
3. Per-request permission resolution, `requirePermission`, and migration of the customer and fulfillment consumers; remove `requireAnyRole` and the obsolete properties. Requires E06-T07 and E08-T07.

Each phase needs PostgreSQL tests (`./run.sh test-postgres`) for constraints, concurrent grant/revoke, and last-owner protection.
