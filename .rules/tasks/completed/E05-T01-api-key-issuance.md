# E05-T01 API Key Issuance, Storage, and Management

## Metadata
- **Owner:** not assigned and sandbox-autopilot
- **Branch:** sandbox/main
- **Parent Plan:** [05-api-keys](../05-api-keys.md); master index [README](../README.md)
- **Canonical References:** [IAM SAD §11, §13](../../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md), [route matrix](../../docs/02-4_SAD_REST_Route_Matrix.md)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md); store-api ADR-038 D8 (reference)
- **Prerequisites:** E01-T02, E03-T08 (approved)
- **Status:** approved (autopilot, run 5)

## Objective
The `apikey` domain on V001 `api_key` (no migration): `ApiKeyContract` (`create`, `list`, `revoke`, `authenticate`, `isActivePublishableKey`), the `/keys` routes, and API-key authentication in chain 3 through `RestApiChainCustomizer`. **Excluded:** the `X-API-Key` header and downstream validation (E05-T02), key management by store permission (E05-T03), the initial secret key (an operational process, as in store-api).

## Acceptance Criteria
- [x] Credentials `pk_<key-id>_<secret>` / `sk_<key-id>_<secret>`; secret = 32 random bytes in URL-safe Base64 without padding (43 chars, so the id may contain `_`); stored `token` = Base64(SHA-256(salt bytes ‖ secret text)), 16-byte random salt; compared in constant time; the prefix and the stored type must agree; the credential is returned only by `POST /keys` and its string form is redacted.
- [x] Revoked, deleted, or deleted-creator keys are rejected (`WARNING apikey.auth.rejected reason=…`, sanitized key id, never the credential); `last_used_at` is written only after a successful validation, at most once per 60 s, with `FOR UPDATE SKIP LOCKED`.
- [x] `/keys`: `POST` (title 1..255, type), `GET` (the creator's keys, revoked included, redacted), `DELETE /keys/{id}` (own keys only, `404` otherwise; a repeat keeps the first revocation); admitted only for an authenticated **secret** key; a publishable key, a person, and a machine are `403`; a bad or revoked key is `401` (HTTP test).
- [x] Key principals carry no identity and no permission (`ApiKeyPrincipal`, authorities `ROLE_API_KEY` and the type only); a key is `403` on every person and machine route (route-matrix test now tries all four credential kinds on every route).
- [x] Logging: `NOTICE audit.apikey.key` for created and revoked keys; no credential, secret, salt, or digest in any log (asserted).
- [x] Build (scratch `app_test`, PostgreSQL 16): apikey 8/0, sso 200/0, architecture 7/0. `./run.sh verify` (PostgreSQL 18): SKIPPED: host-only (verify).

## Session Notes & Progress Ledger
### 2026-12-03 (Session 1, autopilot run 5)
- **Changes:** `apikey.{dto.*, model.ApiKey, repository.ApiKeyRepository, service.ApiKeyContract/ApiKeyService, api.ApiKeyController, config.ApiKeyChainConfiguration/ApiKeyAuthentication}`; chain 3: `/keys` rules for the authority `API_KEY_SECRET` and a bearer-token resolver that leaves `pk_`/`sk_` credentials to the key filter; route matrix (`secret-key` caller kind).
- **Decisions (confirmed by user decision 2026-12-03):** (1) digest encoding: standard Base64 of SHA-256(decoded salt ‖ UTF-8 secret segment), salt stored as standard Base64 (the SAD gives the recipe, not the alphabet); a copied store-api row must authenticate, so store-api is asked for a test vector (below). (2) the key id is `UUID.randomUUID().toString()`; `redacted` is `<prefix>_<id>_***` (store-api's format is not in the references). (3) `/keys` accepts only a secret key; there is no person route to create the first secret key (SAD §11: a trusted operational process; the data copy brings existing keys). (4) title limit 255. (5) `revoked_by` is the creator id.
- **Cross-module:** `/contracts/iam-requests/IAM-REQ-2026-12-03-api-key-test-vector.md`.
- **Next:** E05-T02 needs plan decision P5 (introspection endpoint; recommended) and the ADR-053 header table.

- **Host verify:** PASSED on host `./run.sh verify` at 12b6c43 (orchestrator, 2026-12-03): 441 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18).

### 2026-12-03 (Session 2, autopilot run 6) — test-vector intake
- **CORRECTION:** ASSUMPTION (1) and the `redacted` part of (2) above were WRONG. store-api's answer (`IAM-REQ-2026-12-03-api-key-test-vector.ANSWER`): `salt` and `token` are URL-safe Base64 without padding (we wrote standard Base64), `redacted` is `<pk|sk>_<first 8 of id>_********`, and a credential is split at its first two underscores only. `ApiKeyService` fixed; new `apikey.service.ApiKeyDigestParityTest` pins both vectors. The ASSUMPTION marker for (1) is removed; the key-id and other assumptions stand.
- **Verified:** `./run.sh test-fast apikey`; `./run.sh test apikey` on scratch `app_test` (PostgreSQL 16): 15/0/0. Rows created before this fix (none outside tests) would not authenticate.

- **Host verify:** PASSED on host `./run.sh verify` at 659c23e (orchestrator, 2026-12-03): 462 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18).
- **Confirmed by user decision 2026-12-03:** API keys are stored only as a SHA-256 digest (the store-api recipe); the plaintext key is returned once, at creation, and never again.
