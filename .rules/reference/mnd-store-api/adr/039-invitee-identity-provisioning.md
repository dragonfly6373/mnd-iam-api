# ADR-039: A New Invitee Gets an IAM Identity When Accepting the Invitation

**Status:** APPROVED (2026-11-18) as written, **not implemented**.
**Date:** 2026-11-18
**Scope:** `com.mnd.store.modules.iam`: invitation acceptance (`POST /invites/accept`), the bearer filter, and identity provisioning. Login (`POST /auth/login`) is unchanged.
**Input:** `ADMIN-REQ-2026-11-17-invitee-identity-provisioning.md` (from `mnd-admin-webapp`). See the [processing summary](../docs/ADMIN_WEBAPP_REQUESTS_PROCESSING_SUMMARY.md).
**Related ADRs:** [ADR-002](002-E02-IAM-Module-Architecture.md), [ADR-025](025-multi-tenant-architecture-unified-identity.md), [ADR-028](028-store-scoped-rbac.md), [ADR-029](029-zalo-otp-verification-step-up.md), [ADR-036](036-platform-scoped-roles.md)
**Planned task:** E02-T18 (tracked from the [master index](../tasks/README.md), because the IAM epic is archived)

---

## 1. Problem

Facts checked against source at `07113f6`:

- `IamAuthenticationService.login` resolves `(oidc, sub)` through `resolveVerifiedIdentity` and returns `401 Invalid credentials` when no active `provider_identity` row exists.
- `IamBearerAuthenticationFilter` authenticates every bearer token except on `/health`, `/health/**`, and `/auth/login`. An unknown subject is rejected with `401` before any controller runs, including `/invites/accept`.
- `InviteController.accept` needs an IAM principal and reads the verified email (`email_verified=true`) from the raw token. The IAM SAD §10 says acceptance "requires a valid, already-provisioned OIDC identity".
- No main code creates an `auth_identity` or `provider_identity` row. Only lookups exist, and no operator process is documented.

So a person who has never used the platform cannot accept an invitation. Self-service staff onboarding is impossible today.

## 2. Decisions

| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | Where is the identity created? | **A.** At acceptance: `POST /invites/accept` provisions the identity for an unprovisioned subject, in the same transaction as the profile and roles. **B.** Just-in-time at login, when an unexpired invite exists for the token's email. **C.** Out of band, by an operator, before inviting. | **A.** Creation stays bound to one valid, unconsumed invite and its verified email, and login stays read-only (E02-T10). B turns login into a write path and lets anyone probe which emails have pending invites. C has no endpoint, no audit, and no process. |
| D2 | How does the request reach the controller? | **A.** The bearer filter skips `/invites/accept` (like `/auth/login`), and the security matrix makes it `permitAll`. The controller authenticates the token itself: an IAM session or a provisioned OIDC token resolves as today; otherwise the token must pass the OIDC decoder (signature, configured issuer, audience, expiry) and carry `email` with `email_verified=true`. **B.** A separate endpoint, for example `POST /invites/accept-new`. | **A.** One endpoint and one client flow. The route's authentication moves into the service, which already reads the raw token for the email claim. |
| D3 | What is created? | **A.** Under the existing invite row lock: an `auth_identity`, a `provider_identity` (`provider=oidc`, `entity_id=sub`), the `user` profile, and the invited roles, in one transaction. A failure rolls everything back, including invite consumption. Concurrent acceptances of one invite yield one success; the other sees a consumed invite. **B.** Create the identity first, then accept. | **A.** No orphan identity can exist without an accepted invite. Section 10 of the IAM SAD already describes the profile and role step. |
| D4 | Which subjects may be provisioned? | **A.** Only a subject with **no** active `provider_identity`, only from the configured issuer, and only when the verified email equals the invite email (case-insensitive, trimmed). A provisioned subject follows the existing path. A soft-deleted identity is **not** revived (`403`); re-onboarding a removed person is an operator decision. **B.** Also re-activate deleted identities. | **A.** Deletion is IAM's only deactivation state (SAD §9); reviving it through an invite would undo an administrative removal. |
| D5 | Responses | **A.** `200` with `userId` and `activeRoleIds`, as today. `401`: missing, malformed, expired, or wrongly signed token. `403`: email missing or unverified, email mismatch, or a deleted identity. `409`: a concurrent first acceptance by the same subject won the race. The existing invite outcomes (unknown, expired, replayed token, deleted invited role `410`) are unchanged. A rejected acceptance creates nothing. **B.** New codes. | **A.** The admin app keeps its current error handling. The response never says whether the subject or email already exists. |
| D6 | First login after acceptance | **A.** Unchanged login. The new identity has no verified phone and no TOTP, so ADR-029 D1 applies: `AUTHENTICATED` with `phoneVerificationRequired=true`, and the device is registered as `UNVERIFIED_LOGIN`. No MFA is required for store roles. Platform permissions stay ineffective until MFA is enrolled (ADR-036 D6). **B.** Require phone verification or MFA before the first session. | **A.** It keeps one login policy. The admin app should prompt for phone verification after the first login. Requiring MFA for store staff is a separate policy question. |
| D7 | Several issuers or subjects per person | **A.** Out of scope. One OIDC issuer is configured (IAM SAD §9), so the key is the subject; a different subject is a different identity. Linking needs its own ADR. **B.** Link by email. | **A.** Email-based linking would let anyone who controls an email at another issuer take over an identity. |
| D8 | Audit and logging | **A.** A new identity writes `NOTICE iam.identity.provisioned via=invite authIdentityId=` on `audit.iam.security`; the existing invitation audit on `audit.iam.rbac` is kept. Rejections log at `INFO` (client error) or `WARNING` (bad signature, CONTEXT §1). Email and tokens are never logged. **B.** Ordinary logs. | **A.** Creating an identity is a security event (CONTEXT §1, ADR-031). |

ADR-029 superseded ADR-026's "account-holder auto-creation" for OTP. This record does not reintroduce it: it creates a **staff** identity, never an `account_holder` or customer, and only through a valid invite.

## 3. Consequences

- `IamSecurityConfiguration` and `IamBearerAuthenticationFilter.shouldNotFilter` both change for `/invites/accept`; IAM SAD §10 and §13 are updated.
- V001 already has `UNIQUE INDEX "IDX_provider_identity_provider_entity_id" (entity_id, provider)`, not partial, so it also covers soft-deleted rows. Concurrent first acceptances by one subject therefore produce one row (the loser gets a constraint violation mapped to `409`), and a deleted subject can never be provisioned again, which matches D4. No migration is expected.
- The admin app's "may not be registered for admin access" dead end becomes a normal acceptance.

## 4. Alternatives Considered

- **Just-in-time at login (D1-B)** and **operator provisioning (D1-C):** rejected above.
- **A public sign-up endpoint:** rejected; unknown subjects must not be able to create identities without an invite.
