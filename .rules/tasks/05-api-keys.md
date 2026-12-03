# Epic 05: API Keys

**Status:** CONFIRMED (2026-11-20, by the user through E00-T04) from the [extraction plan](../plans/iam-sso-extraction-plan.md) and [ADR-001](../adr/001-stack-and-extraction-model.md). Assumes OD5-A and OD7.

## Scope

The `apikey` domain with the source system's behavior: publishable and secret keys, their storage and management, and how downstream services validate them without a gateway. Master index: [README](README.md).

**Excluded:** store-scoped secret keys (rejected, F6); POS terminals (client credentials, E03-T06).

**Source evidence:** [IAM SAD](../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md) §11, §13 (key principal isolation, hot-path cost); store-api [ADR-038](../reference/mnd-store-api/adr/038-admin-client-staff-api-access.md) D8.

## Tasks

- [x] **E05-T01: Key issuance, storage, and management.** **Done and approved** (autopilot run 5, [brief](completed/E05-T01-api-key-issuance.md)). Original text: `pk_<key-id>_<secret>` and `sk_<key-id>_<secret>` formats; salted SHA-256 digest with constant-time comparison; `/keys` create, list (redacted), revoke; creator ownership; `last_used_at` written at most once per 60 s with `SKIP LOCKED`; key authentication plugs into security chain 3 (E03-T08). **Acceptance:** credential returned only on creation; prefix and stored type must agree; revoked, deleted, or deleted-creator keys rejected; key principals carry no identities or permissions. Needs E01-T02, E03-T08.
- [x] **E05-T02: Validation for downstream services.** **Done and approved** (autopilot run 5, [brief](completed/E05-T02-api-key-validation.md)). Original text: Opaque keys cannot be verified through JWKS; implement plan decision **P5** (recommended: an introspection endpoint for machine clients, with a downstream cache whose TTL bounds revocation delay), including `isActivePublishableKey` for storeconfig's channel references. **Acceptance:** introspection requires a machine-client token; revocation takes effect within the documented TTL; no credential in logs. Needs E05-T01, E03-T06.
- [x] **E05-T03: Publishable-key management by store permission.** **Done and approved** (autopilot run 6, [brief](completed/E05-T03-store-publishable-keys.md); the platform-permission route is open, assumptions (confirmed by user decision 2026-12-03) in the brief). Original text: ADR-038 D8 (approved in store-api, not implemented there): publishable keys managed by holders of `store.api_keys.manage` or a platform permission, with step-up; a store permission never creates a secret key. **Acceptance:** secret-key creation through a store permission is `403`; step-up required and consumed. Needs E05-T01, E02-T03, E04-T05.

## Verification Gates

- **Exit (M3):** parity tests for SAD §11; store-api's storefront routes accept publishable keys validated through E05-T02 in a non-production environment.

## Session Notes

- **2026-11-20:** epic drafted from the extraction plan. Not started.
- **2026-11-20:** E00-T04 review against ADR-001: E05-T01 needs E03-T08.
- **2026-11-20:** roadmap confirmed by the user (E00-T04). No task activated.
- **Amendments (2026-12-02, [drift inventory](../docs/STORE_API_IAM_DRIFT_2026-12-02.md) §2.5):** E05-T02 exposes the ADR-053 header decision table (publishable key only in `X-API-Key`; a person's bearer wins; a secret key in the header is `401 invalidApiKeyHeader`); E05-T03 uses `store.api_keys.manage` (ADR-038 D6).
