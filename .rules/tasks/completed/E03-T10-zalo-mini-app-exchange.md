# E03-T10 Zalo Mini App Exchange

## Metadata
- **Owner:** not assigned and autopilot run 8 (sandbox-autopilot)
- **Branch:** sandbox/main
- **Parent Plan:** [03-sso-authorization-server.md](../03-sso-authorization-server.md); master index [README](../README.md)
- **Canonical References:** [drift inventory](../../docs/STORE_API_IAM_DRIFT_2026-12-02.md) §2.4, §3 (OD-Z1, OD-Z2); [claims contract](../../docs/02-2_SAD_Token_Claims.md)
- **Local Specs & ADRs:** [ADR-006](../../adr/006-zalo-mini-app-token-exchange.md) (user decision 2026-12-03, OD-Z1 = A); ADR-001 D13, D16; ADR-003 D0; store-api ADR-049 D2/D3, ADR-068, ADR-070 (evidence)
- **Prerequisites:** E03-T03 (sign-in policy), E03-T04 (client policy), E03-T05 (claims), E04-T01 (MFA status): all approved
- **Status:** approved (autopilot, run 8)

## Objective
Sign a Zalo Mini App user in by RFC 8693 token exchange at `POST /oauth2/token`: verify the Zalo access token behind a port, resolve the identity (provider `zalo_mini_app`), issue a 15-minute IAM access token (no refresh token). **Excluded:** the Mini App phone token and recording a verified phone (ADR-006 D8, E04-T07), real Zalo calls (need credentials), registering the real Mini App client (E07-T04).

## Acceptance Criteria
- [x] A valid (dev-adapter) Zalo token yields an access token for the resolved identity: `sub` = IAM identity id, `amr=["zalo"]`, `claims_version`, `expires_in` ≤ 900, no `refresh_token`, `issued_token_type`; a second exchange returns the same identity (`ZaloTokenExchangePostgresTest`).
- [x] The token works on the REST chain (`GET /iam/me` 200).
- [x] Refusals: Zalo refuses the token → `400 invalid_grant`; Zalo unreachable → `503 temporarily_unavailable`; other `subject_token_type` → `invalid_request`; unknown client → `401`; a machine client → `unauthorized_client`; an identity with an enabled TOTP factor → `invalid_grant` (MFA is never bypassed, ADR-006 D6).
- [x] Policy: `ClientPolicy` accepts a public client with the token-exchange grant only (`ClientPolicyTest`); `MachineClientContract.registerMiniAppClient` registers it.
- [x] Zalo adapters: Graph adapter (HMAC `appsecret_proof`, 2 s / 3 s, body error codes) against an in-process fake (`GraphZaloAdapterTest`, 8); dev adapter refused with `prod`; no adapter → `temporarily_unavailable`.
- [x] Logging: `NOTICE audit.authentication.login auth.login.succeeded provider=zalo_mini_app`; `WARNING auth.login.failed … reason=invalidZaloToken|mfaRequired` asserted; the token and the Zalo user id are never logged (`assertNotContains`).
- [ ] **SKIPPED: host-only (needs Zalo Mini App credentials):** a call against the real Zalo Graph API.

## Session Notes & Progress Ledger
### 2026-12-03 (Session 1, autopilot run 8)
- **Changes:** `authentication.service` (`ZaloIdentityVerifier`, `ZaloLocationResolver`, `GraphZaloAdapter`, `DevZaloAdapter`, `ZaloMiniAppConfiguration`, `ZaloMiniAppSignInContract/Service`, `ZaloSignInException`, `ZaloException`), `sso.config.ZaloTokenExchange` (converter and provider; the library's own exchange removed), `PublicClientRefresh` (public client for the exchange grant), `TokenClaimsCustomizer` (exchange is a person grant, `amr` `zalo`), `ClientPolicy`, `MachineClientContract.registerMiniAppClient`; properties `iam.zalo-mini-app.*`; `.env.example` names only.
- **Verified (scratch `app_test`, PostgreSQL 16):** `GraphZaloAdapterTest` 8/0/0, `ZaloTokenExchangePostgresTest` 7/0/0 (incl. location route, E03-T11); `ClientPolicyTest` in test-fast sso 102/0/0.
- **Decisions:** ADR-006 D6 (TOTP identities refused) and D8 (phone token not in this slice) are design details of this run: ASSUMPTION (needs user confirmation).
- **Next:** E03-T11 (same run), E04-T07 (blocked on D8, see its note).

### 2026-12-03 (autopilot run 9) — host evidence
- **Verified (host):** PASSED on host `./run.sh verify` at `91b7bfc` (orchestrator, 2026-12-03): 495 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18 and the two proxy HTTP tests).
