# E02-T04 Invitations and Invitee Provisioning

## Metadata
- **Owner:** not assigned and Claude (autopilot run 4)
- **Branch:** sandbox/main
- **Parent Plan:** [02-authorization](../02-authorization.md); master index [README](../README.md)
- **Canonical References:** store-api SAD §10 and ADR-039 (reference copies under `.rules/reference/mnd-store-api/`); [route matrix](../../docs/02-4_SAD_REST_Route_Matrix.md)
- **Local Specs & ADRs:** [ADR-004](../../adr/004-sign-in-mfa-step-and-invite-acceptance.md) (F14 = A, user decision 2026-12-02)
- **Source evidence (read-only, named by this brief):** `../mnd-store-api` `modules/iam/service/InvitationService.java`, `InviteeIdentityProvisioner.java`, `StoreRoleAuthorizationService.java`, `api/InviteController.java`
- **Prerequisites:** E02-T03, E03-T03, E03-T08 (done)
- **Status:** approved (autopilot run 4, user decision 2026-12-02)

## Objective
Staff invitations with the store-api shape (issue, SHA-256 digest of a 256-bit token, replacement of expired ones, role-subset authorization) and the acceptance **inside the authorization flow** (F14 = A): `/oauth2/authorize` carries `invite_token`; after the federated sign-in the AS provisions the identity and accepts the invitation in one transaction under the invite row lock. Excluded: `POST /invites/accept` (no verified email at the resource side, see OD1), invitation lists or revocation routes, e-mail delivery of the link (the issuing client shows it).

## Decisions
- **OD1 (confirmed by user decision 2026-12-03).** `POST /invites/accept` is not built: store-api verified the invitee's email from the raw OIDC ID token, which this resource chain never sees (access tokens carry no email). An existing identity accepts in the same authorization-flow step as a new one (ADR-004 D8). ADR-004 D11 was amended accordingly.
- **OD2 (confirmed by user decision 2026-12-03).** Only OIDC upstreams can accept (verified `email` claim); plain OAuth2 upstreams (Facebook) cannot (ADR-004 D9).
- **OD3 (confirmed by user decision 2026-12-03).** The raw invite token travels in the authorization request's query and so sits in the saved request of the PostgreSQL session (30 minutes) until the sign-in consumes or refuses it; it is single-use and the stored invite holds only its digest. A refused sign-in leaves the token usable until expiry (no attempt counter; the 256-bit token is not guessable).
- **OD4.** Refusal reasons (`invite_unknown`, `_expired`, `_revoked`, `_already_used`, `_email_mismatch`, `_email_unverified`, `_roles_gone`, `_identity_deactivated`, `_conflict`) are shown on the sign-in page through `/login?error=<code>`; `unknown` and `email_mismatch` log `WARNING`, the others `INFO`.

## Acceptance Criteria
- [x] Brand-new invitee accepts inside the flow: identity, provider identity (provenance `invite`), staff profile with the upstream names, roles, invite consumed, tokens for the store (`InvitationPostgresTest`).
- [x] A sign-in without an invitation still creates no staff identity; an existing identity accepts for itself; a deactivated one is refused and nothing is consumed.
- [x] Expired, replaced (revoked), already used, unknown, email mismatch, unverified or missing email, and deleted roles are refused with their reason and create nothing.
- [x] Single acceptance under concurrency (row lock): two simultaneous acceptances, one identity.
- [x] Issue: needs `store.roles.grant` and every invited permission (`403`), roles of one existing store (`400`), `409` for a pending invitation or an existing profile, expired replaced, token shown once and stored as a digest.
- [x] Route `POST /invites` in the matrix, covered by `RestRouteMatrixPostgresTest`.
- [x] Logging: `NOTICE audit.rbac.invite` for `invite.issued` and `invite.accepted`, asserted; token, email, and subject never logged (asserted).
- [x] Build: full `./run.sh test` on scratch `app_test` (PostgreSQL 16); `./run.sh verify` (PostgreSQL 18): SKIPPED: host-only (verify).

## Session Notes & Progress Ledger
### 2026-12-02 (Session 1, autopilot run 4)
- **Verified:** `./run.sh test <structure>` per structure on scratch `app_test` (PostgreSQL 16, JDK 25; the full suite no longer fits one 10-minute call): architecture 7, common 23, health 5, identity 14, rbac 72 (incl. `InvitationPostgresTest` 8), mfa 29, authentication 39 (incl. `FederatedSignInServiceTest` +2), sso 200 (after fixing the route-matrix prefix check and `RestApiChainPostgresTest`); 0 failures; `BaselineSchemaPostgresTest` 10 skipped (host-only).
- **Changes:** `rbac.{model.Invite/InviteRbacRole(+Id), repository.InviteRepository/InviteRbacRoleRepository, dto.InviteRequest/InviteIssued/InviteeSignIn/InviteAcceptance, service.InvitationContract/Service/InviteRefusedException, api.InviteController}`, `identity.service.UserProfileContract.isEmailInUse/createStaffProfile`, `authentication.{dto.InviteContext, config.FederatedUserConfiguration (reads `invite_token` from the saved request), config.SignInFailureHandler, service.FederatedSignInService.signIn(…, invite), SignInRefusedException.publicCode}`, login page messages, `StubOidcProvider.nextEmail`, route matrix.
- **Cross-module:** `/contracts/iam-requests/IAM-REQ-2026-12-02-invite-acceptance-in-authorization-flow.md` tells the admin app and store-api how to start an acceptance.
- **Next:** E04-T02 (OTP engine).

### 2026-12-03 (orchestrator, host evidence)
- **Verified:** PASSED on host `./run.sh verify` at 5628c49 (orchestrator, 2026-12-03); V013 missing from ApplicationPostgresTest's expected list was fixed by the orchestrator (411 run, 0 failures, 0 errors, 0 skipped, incl. BaselineSchemaPostgresTest on PostgreSQL 18).
