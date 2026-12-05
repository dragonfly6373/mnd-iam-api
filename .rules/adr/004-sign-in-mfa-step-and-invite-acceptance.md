# ADR-004: MFA Step in the Sign-In Flow and Invitation Acceptance Inside the Authorization Flow

**Status:** APPROVED (2026-12-02, by the user: "user decision 2026-12-02", F14 = A, E04-T01 OD3 = A). The design details in §2 were drafted by autopilot run 4 under those decisions; they are marked where they are an ASSUMPTION.
**Date:** 2026-12-02
**Scope:** `authentication` (chain 2 pages, session), `sso` (chain 1 gate, token claims), `mfa` (TOTP verification), `rbac` (invitations)
**Related ADRs:** [ADR-001](001-stack-and-extraction-model.md) D13 (chains), D14 (sessions); store-api ADR-029 (MFA, step-up), ADR-036 (platform roles need MFA), ADR-039 (invitee provisioning, reference copy under `.rules/reference/mnd-store-api/adr/`)
**Related tasks:** E04-T01 (closes OD3), E02-T04 (F14), E04-T04 (trusted devices, later), E04-T05 (step-up)

## 1. Problem

1. E04-T01 built TOTP verification but nothing asks for it: store-api issued its own MFA challenge token, which this issuer does not have (OD3 of the brief).
2. Store-api's `POST /invites/accept` takes a raw OIDC ID token and provisions a brand-new invitee (ADR-039). In this issuer the identity is created by the federated sign-in, which refuses an unknown subject (E03-T03); a brand-new invitee could never sign in to accept (finding F14).

## 2. Decisions

### MFA step (E04-T01 OD3 = A, user decision 2026-12-02)

| # | Decision |
|---|---|
| D1 | An identity with an **enabled** TOTP factor must pass a TOTP code or a recovery code on the authorization server's own page in chain 2 after the federated sign-in and **before** the authorization code is issued. |
| D2 | Mechanism (design detail, confirmed by user decision 2026-12-05 (batch)): a filter in chain 1 stops `/oauth2/authorize` when the session's principal has no `FACTOR_TOTP` authority and the identity has an enabled factor; it saves the request and redirects to `GET /login/mfa` (chain 2). `POST /login/mfa` (CSRF on) calls `TotpContract.verifyLogin`; on success the session principal is replaced by one that also holds the `FACTOR_TOTP` factor authority (issued-at = now), then the saved authorization request is replayed. The session id is kept (the federated sign-in already rotated it; the session registry's `sid` stays valid). Lockout is the E04-T01 one (five failures, 15 minutes); the page always answers with one generic message. |
| D3 | Claims: an access token (and ID token) of a session that passed the step carries `amr = ["fed","otp"]`; otherwise `["fed"]`. Added `acr`: `urn:mnd:iam:acr:fed` (federated sign-in only) or `urn:mnd:iam:acr:mfa` (federated sign-in plus TOTP or recovery code). The values are this service's own (ASSUMPTION; no standard value fits). `mfa_enabled` keeps its meaning. |
| D4 | `platform_permissions` are non-empty only for a token whose session has `otp` in `amr`, in addition to the enabled factor and the active staff user (ADR-036). A refresh keeps the authorization's original session factor, so a factor enrolled after sign-in does not turn on platform codes until the person signs in again. |
| D5 | An identity without an enabled factor is not asked for a code. Whether an identity must enroll (mandatory MFA for staff) is not decided here (product policy; open). |

### Invitation acceptance inside the authorization flow (F14 = A, user decision 2026-12-02)

| # | Decision |
|---|---|
| D6 | A brand-new invitee (no IAM identity) accepts **inside the authorization flow**. The admin app starts `GET /oauth2/authorize` with the usual parameters plus `invite_token=<the invitation token>` (an additional authorization-request parameter; the saved request keeps the whole query through the federated round trip, so no new session state is needed). |
| D7 | After the federated sign-in, when `(provider, subject)` is unknown **and** the saved authorization request carries an `invite_token`, the sign-in provisions the identity and accepts the invitation in one step: one transaction, the invite row locked `FOR UPDATE`, identity and `provider_identity` created, the `user` profile created, the invited store roles activated, the invite consumed. Any failure rolls all of it back and the sign-in is refused with a clear reason. |
| D8 | A federated sign-in **without** a valid invite still does not create a staff identity (`iam.self-registration.enabled` is the only other path, unchanged). A known identity that carries an `invite_token` accepts the invite for itself in the same sign-in step (the existing-identity case of `POST /invites/accept`). |
| D9 | Conditions (ADR-039 D4 kept): the upstream must be an OIDC provider whose ID token has `email` with `email_verified=true`, equal to the invite email (trimmed, case-insensitive). Plain OAuth2 providers cannot accept an invitation (no verified email; ASSUMPTION). A deactivated identity is never revived (`403`). |
| D10 | Refusal reasons, shown on the sign-in error page and logged: `invite_unknown`, `invite_expired`, `invite_revoked`, `invite_already_used`, `invite_email_mismatch`, `invite_email_unverified`, `invite_roles_gone`. The reasons are specific for the invitee, who already holds the token; they never say whether another subject or email exists. |
| D11 | **Amended 2026-12-02 (run 4):** `POST /invites` (issue, with the role-authorization rules) is a chain-3 route; `POST /invites/accept` is **not** built (no verified email at the resource side; an existing identity accepts in the same sign-in step, D8; ASSUMPTION, E02-T04 OD1). The token is shown once; only its SHA-256 digest is stored (ADR-039/SAD §10). Audit: `NOTICE iam.identity.provisioned via=invite` and `invite.accepted` on `audit.rbac.invite` (never email, subject, or token). |

## 3. Consequences

- The admin app (a proposal in `/contracts/iam-requests/`) starts the acceptance link as an authorization request with `invite_token`; it does not call `POST /invites/accept` for new invitees.
- `TokenClaimsService` gains the session-factor input; tokens of persons carry `acr`.
- Open and untouched by this ADR: mandatory MFA enrollment, trusted devices (E04-T04), MFA reset (E04-T06), `prompt=none` with a pending MFA step (answers `login_required`; ASSUMPTION).

## 4. Approval Record

- **2026-12-02:** the user decided F14 = A and E04-T01 OD3 = A (autopilot run 4 brief). §2 D6, D8, D1 and D5 restate those answers; D2–D4 and D7, D9–D11 are autopilot's design under them, to be reviewed with the tasks.

## 5. Rejected Alternatives

- **Accept through `POST /invites/accept` with the raw ID token (store-api's shape) for a new invitee:** this issuer's ID tokens come from the authorization server for an existing identity; the new subject has only an upstream token. Rejected by F14 = A.
- **MFA challenge token (store-api's shape):** needs a second, non-standard login endpoint; the authorization flow's own page keeps one flow for every client.
