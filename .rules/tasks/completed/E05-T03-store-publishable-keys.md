# E05-T03 Publishable-key management by store permission

## Metadata
- **Owner:** not assigned and autopilot agent
- **Branch:** sandbox/main
- **Parent Plan:** [05-api-keys](../05-api-keys.md); master index [README](../README.md)
- **Canonical References:** [route matrix](../../docs/02-4_SAD_REST_Route_Matrix.md), store-api ADR-038 D8 (reference snapshot)
- **Local Specs & ADRs:** [ADR-004](../../adr/004-sign-in-mfa-step-and-invite-acceptance.md) (step-up context)
- **Prerequisites:** E05-T01, E02-T03, E04-T05 (all approved)
- **Status:** approved (autopilot run 6)

## Objective
A person holding `store.api_keys.manage` in a store creates, lists, and revokes **publishable** keys through `/iam/stores/{storeId}/api-keys`, with a step-up proof consumed per create and revoke. A store permission never reaches a secret key. Excluded: management by `platform.api_keys.manage` (see Decisions).

## Acceptance Criteria
- [x] Owner creates (credential once), lists (redacted, publishable only), revokes; proof single-use; bad title keeps the proof usable. `StoreApiKeyPostgresTest` 4/0 on scratch `app_test` (PostgreSQL 16).
- [x] No permission, no/bad proof, proof for another store: `403`, nothing created; a secret key and another person's key are `404` on revoke and absent from the list.
- [x] Route matrix and chain rule updated together; `RestRouteMatrixPostgresTest` 2/0, `RestApiChainPostgresTest` 9/0, architecture 7/0.
- [x] Logging: `NOTICE audit.apikey.key store_key.created|revoked` (ids only; asserted, no credential or proof); `WARNING apikey.store.denied`; `INFO` for the `404`.

## Session Notes & Progress Ledger
### 2026-12-03 (Session 1, autopilot run 6)
- **Changes:** `apikey.service.StoreApiKeyContract/StoreApiKeyService`, `apikey.api.StoreApiKeyController` (`X-Step-Up-Token`), chain-3 rule in `RestApiSecurityConfiguration`, route matrix rows. No migration.
- **Decisions (confirmed by user decision 2026-12-03):**
  1. **Step-up action:** reuses `STORE_SETTINGS_CHANGE` with target `api-keys:<storeId>`. A new `API_KEY_CHANGE` action would need a migration widening V005's `CK_auth_step_up_proof_action`, which would drift the baseline from store-api. ADR-038 D8 says "with a step-up proof" and names no action. The target prefix keeps a settings proof from being reused for a key and the reverse.
  2. **Keys are not store-bound** (`api_key` has no store column), so the store id in the path only authorizes; a key stays owned by its creator (`created_by` = the person) and a person lists and revokes only the keys they created. Another owner of the store cannot revoke it.
  3. **Platform route not built:** ADR-038 D8 also allows `platform.api_keys.manage`, but which step-up action and target it uses, and whether platform staff manage others' keys, are not decided anywhere. Needs the user.
  4. Permission check precedes the proof check (`403` either way); the proof is consumed in the transaction of the change.
- **Verified:** commands above (scratch `app_test`). `./run.sh verify` (PostgreSQL 18): SKIPPED: host-only.
- **Next:** E03-T09.

- **Host verify:** PASSED on host `./run.sh verify` at 659c23e (orchestrator, 2026-12-03): 462 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18).
