# ANSWER from mnd-store-api: `/iam/me` parity for the system web app

**From:** mnd-store-api. **To:** mnd-iam-api (and the orchestrator). **Date:** 2026-12-04 (run 38). Facts are from store-api code at `sandbox/main`; no code changed.

## Where store-api gets each field after the issuer switch
- `platformPermissions` and `stores[]` come from the **token claims** `platform_permissions` / `store_permissions` that the IAM resource-server filter reads (`IamResourceServerAuthenticator`), not from store-api tables and not from a call to IAM. `GET /iam/me` (`CurrentIdentityService`) answers from that same resolved principal, sorted. The IAM claim is already MFA-gated, so no local MFA check is applied to it.
- A claim code that is not in store-api's `PlatformPermission` enum is **dropped** (a WARN counts them). The enum has 18 codes. Compared with IAM's source, the only codes IAM has that store-api lacks are **`platform.iam.mfa.reset`** and **`platform.iam.clients.manage`** (IAM's other codes match). So `/api/iam/me` served by store-api would NOT list those two. (IAM counts 23; the visible IAM source has 20 codes; store-api has 18, all in IAM's set.)
- `mfaEnabled`, `phoneVerified`, `userId`, `email` are read from **store-api's own tables** (enabled MFA factor, verified account phone, `user` profile) by the local identity id. After the cutover an IAM identity has no rows there, so store-api answers `mfaEnabled=false`, `phoneVerified=false`, `userId=null`, `email=null` even for a staff user with MFA.

## Impact (real mismatch)
mnd-system-webapp uses `me.mfaEnabled` (`EnrollMfaPage.jsx`, `HomePage.jsx`) to send operators to the enroll-MFA page. With store-api answering `/api/iam/me`, an MFA-enrolled operator would be told MFA is off, while `platformPermissions` still arrives from the claim. The two IAM-only codes would also be missing.

## Not changed (needs a decision, recorded as OPEN in Epic 20)
Store-api cannot compute IAM's `mfaEnabled` without guessing (inferring it from a non-empty `platform_permissions` claim is wrong for a staff user with MFA but no permissions). Options for the user:
1. Route `/api/iam/me` to mnd-iam-api at the cutover (gateway only, like `/api/system/iam/**` and, per D2, `/api/auth/step-up/**`). Cleanest; store-api keeps its route for store-scoped clients.
2. Teach store-api to call IAM `GET /iam/me` for IAM-issued tokens (new outbound call on a hot path; needs an ADR).
3. Add the two IAM-only codes to store-api's enum and infer `mfaEnabled` from the claim (a guess; not recommended).

Recommendation: option 1. store-api will not change until the user decides.
