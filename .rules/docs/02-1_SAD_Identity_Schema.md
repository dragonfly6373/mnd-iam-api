# SAD: IAM Baseline Schema

**Status:** living specification (E01-T01, 2026-11-20). Owner: identity core (E01).
**Decisions:** [ADR-001](../adr/001-stack-and-extraction-model.md) D6, D15 (faithful extraction, `text` ids, Flyway from `V001`).

## 1. Source and Parity

The baseline recreates the 22 IAM tables of `mnd-store-api` in their final applied shape at store-api commit `d2e6085`.

- **Migrations:** each file names its source migration and is generated from it, not retyped.

  | Here | store-api source | Tables |
  | --- | --- | --- |
  | `V001__identity_and_access_management.sql` | V001 | `account_holder`, `api_key`, `auth_identity`, `auth_mfa_factor`, `auth_mfa_recovery_code`, `auth_password_reset_token`, `auth_verification`, `invite`, `invite_rbac_role`, `provider_identity`, `"user"`, `user_preference`, `user_rbac_role` |
  | `V002__store_scoped_roles.sql` | V030 | `store_role`, `store_role_permission` |
  | `V003__otp_challenge_and_zalo_oa_token.sql` | V031 | `auth_otp_challenge`, `iam_zalo_oa_token`; account-phone unique index on `auth_verification` |
  | `V004__trusted_device.sql` | V032 | `auth_trusted_device` |
  | `V005__step_up_proof.sql` | V033 + the final action check of V042, V044 | `auth_step_up_proof` |
  | `V006__platform_roles.sql` | V042 without its step-up `ALTER`s | `platform_role`, `platform_role_permission`, `platform_role_assignment` |

- **Tables of this repository (not in store-api, outside the parity check):**

  | Here | Decision | Tables |
  | --- | --- | --- |
  | `V007__store_directory.sql` | [ADR-003](../adr/003-store-directory.md) D2 (E01-T03) | `store_directory` (`store_id` PK, `status` `active`/`deactivated`, `source_changed_at`); filled only by store-api pushes and the E07-T02 copy |

- **Deviations, all intentional (E01-T01 D1–D3):**
  - Table names are unqualified, not `public.`-prefixed. Flyway's configured schema applies; in `public` the result is identical.
  - `CK_auth_step_up_proof_action` is created in its final form, with actions `ACCOUNT_PHONE_CHANGE`, `STORE_SETTINGS_CHANGE`, `PAYMENT_METHOD_CHANGE`, `PLATFORM_ROLE_CHANGE`, and `PAYMENT_REFUND`.
  - store-api's data-only grant migrations (V036, V039, V044, V046–V051, V053) are not copied. A new `iam_db` starts empty; role templates are code (E02-T01); copied roles bring their permissions (E07-T02).
- **Deliberate departure from parity (E04-T07, user decision 2026-12-03 Q15):** `V016` adds `IDENTITY_LINK` to `CK_auth_step_up_proof_action`; the snapshot carries the same value (patched by hand, header notes it). Regenerating the snapshot from store-api alone would drop it: re-apply it.
- **Parity check:** `BaselineSchemaPostgresTest` dumps the 22 tables (`pg_dump --schema-only`) after this repository's migrations and compares them line by line with `src/test/resources/schema-parity/store-api-iam-schema.sql`. That snapshot is produced by `tools/schema-parity/dump-store-api-iam-schema.sh <store-api migration dir> <commit>`, which applies all store-api migrations to a throwaway PostgreSQL 18 container. On 2026-11-20 the two dumps were identical (1,060 lines).
- **Changing a baseline table later** needs a new forward migration *and* a deliberate snapshot update, recorded in that task's ledger with the reason. Refresh the snapshot from store-api only while store-api is still the write master (plan P7).

## 2. Kept Quirks

These are kept for data and behavior parity. A later task may fix one only through a new migration, with the reason recorded and E07-T02's data copy checked.

| Table / index | Behavior | Consequence for code |
| --- | --- | --- |
| `IDX_provider_identity_provider_entity_id` | Unique on `(entity_id, provider)` **including soft-deleted rows** | Reactivate or recover deliberately; never insert a duplicate after soft delete (source SAD §6). |
| `IDX_user_deleted_at`, `IDX_invite_deleted_at` | Index `deleted_at IS NOT NULL` (the other tables index `IS NULL`) | None for correctness; only an indexing difference. |
| `user_rbac_role`, `invite_rbac_role` | `varchar(255)` ids, `CURRENT_TIMESTAMP` defaults, composite primary keys, no FK to roles | Validate role ids through the RBAC owner (E02). E02-T01: `StoreRoleService` grants only roles of the acting store, to an active `auth_identity` (identity's `UserLookupContract.isActiveAuthIdentity`). |
| `user_preference.user_id`, `platform_role_assignment.user_id` | No foreign key | Reject writes for missing or deleted users; reconcile orphans. |
| `api_key` `IDX_api_key_token_unique` | Unique **including soft-deleted rows** | Revoked and deleted are distinct states; check both at authentication. |
| `auth_mfa_factor` | Unique per `(auth_identity_id, provider)` only while `pending` or `enabled` | Disabled factors may repeat. |
| `auth_verification` | Account phone (`entity_type='phone'`, verified, active) unique by number; `contact_phone` may repeat | Owning modules store contact phones and the verification id. |
| `store_role_permission`, `platform_role_permission` | `permission` has no CHECK | The code-defined catalog validates stored codes at startup (E02). Store codes: `StoreRbacStartupVerifier` (E02-T01); platform codes: E02-T02. |
| Children of `auth_identity` | Hard-delete cascades (`ON DELETE CASCADE`) | Soft delete does not cascade; deactivation must revoke explicitly. |

Behavior tests for these rules: `src/test/java/com/mnd/iam/migration/BaselineSchemaPostgresTest.java`.

## 3. Not in the Baseline

Authorization-server tables, sign-in sessions (Spring Session JDBC), and the revocation table come with E03 in later migrations. The input SADD's `iam_token_blacklist` and its UUID schema were rejected (processing summary §2).
