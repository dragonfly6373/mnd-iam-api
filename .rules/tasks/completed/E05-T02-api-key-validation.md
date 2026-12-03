# E05-T02 Validation of API Keys for Downstream Services

## Metadata
- **Owner:** not assigned and sandbox-autopilot
- **Branch:** sandbox/main
- **Parent Plan:** [05-api-keys](../05-api-keys.md); master index [README](../README.md)
- **Canonical References:** [IAM SAD §11](../../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md), [route matrix](../../docs/02-4_SAD_REST_Route_Matrix.md), [drift inventory §2.5](../../docs/STORE_API_IAM_DRIFT_2026-12-02.md)
- **Local Specs & ADRs:** [extraction plan](../../plans/iam-sso-extraction-plan.md) P5; store-api ADR-053 (reference through the drift inventory)
- **Prerequisites:** E05-T01, E03-T06 (approved)
- **Status:** approved (autopilot, run 5). Plan decision P5 = A (the plan's recommendation) is taken as given; the user did not restate it (confirmed by user decision 2026-12-03).

## Objective
Opaque keys cannot be verified through JWKS, so a downstream service asks this one. Machine routes `POST /system/api-keys/introspection` and `GET /system/api-keys/{keyId}/active-publishable` (scope `iam.api_keys.introspect`), with the ADR-053 header rule. **Excluded:** the downstream filter itself (store-api, E07-T01), a person's bearer winning over the header (downstream), rate limits (E06-T03).

## Acceptance Criteria
- [x] Introspection needs a machine-client token with the scope (`403` for another scope or a person; matrix test, now also checking that the right kind and scope is not refused by the chain).
- [x] Answer: `active` and, only when active, `keyId`, `type`, `creatorId`; `cacheTtlSeconds` (`iam.api-keys.introspection-cache-ttl`, default `PT1M`) bounds the revocation delay at a downstream cache; revoked takes effect at once here (HTTP test).
- [x] ADR-053 rule: a secret key presented as `API_KEY_HEADER` is inactive with the reason `invalidApiKeyHeader` (`WARNING apikey.introspection.rejected`); as `BEARER` it is active. Any other failure is inactive with no reason.
- [x] `isActivePublishableKey` as `GET .../active-publishable`: false for secret, revoked, unknown, deleted, deleted-creator; no `last_used_at` write.
- [x] The credential travels in the body and is never logged (asserted); `Introspect.toString` redacts it.
- [x] Build (scratch `app_test`, PostgreSQL 16): apikey 11/0, architecture 7/0; sso structure 200/0 before this task's route additions, route matrix re-run green after. `./run.sh verify` (PostgreSQL 18): SKIPPED: host-only (verify).

## Session Notes & Progress Ledger
### 2026-12-03 (Session 1, autopilot run 5)
- **Changes:** `apikey.{dto.ApiKeyIntrospection/ApiKeyIntrospectionBodies/CredentialSource, api.ApiKeyIntrospectionController}`, `ApiKeyContract.introspect`, `MachineClientContract.SCOPE_API_KEY_INTROSPECT`, chain-3 rules, route matrix; `RestRouteMatrixPostgresTest` mints a machine token with every machine scope.
- **Decisions (confirmed by user decision 2026-12-03):** (1) P5 = A taken from the plan's recommendation; (2) route and scope names; (3) the 60-second default TTL; (4) the answer is `200` with `active=false` for a bad key (RFC 7662 style) rather than `401`.
- **Cross-module:** proposal for store-api's downstream filter in `/contracts/iam-requests/IAM-REQ-2026-12-03-api-key-introspection.md`.
- **Next:** E05-T03 (store permission `store.api_keys.manage` plus step-up) is a policy-shaped task (who may create publishable keys through which route); not started in this run (task cap).

- **Host verify:** PASSED on host `./run.sh verify` at 12b6c43 (orchestrator, 2026-12-03): 441 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18).
