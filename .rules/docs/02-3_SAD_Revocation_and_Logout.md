# Revocation and Logout (E03-T07)

Source: plan P3 (single log-out) and R3 (revocation delay); replaces the input's `iam_token_blacklist` and Redis (OD4-A).

## 1. What is revoked, and when it takes effect

| Action | Mechanism | Takes effect |
| --- | --- | --- |
| Client calls `POST /oauth2/revoke` (refresh or access token; a public client sends `client_id` only) | The library marks the tokens of the authorization invalidated; `DigestingAuthorizationService.save` writes `NOTICE audit.sso.token sso.token.invalidated` | Refresh at once; UserInfo at once |
| Refresh-token reuse (E03-T04) or authorization-code replay | Authorization deleted / invalidated | At once |
| Credential, MFA, or account-phone change, deactivation, operator action | `TokenRevocationContract.revokeAllForIdentity(identityId, reason)`: deletes every authorization of the identity, raises the cutoff in `iam_token_revocation` (V012), deletes the identity's `spring_session` rows (`SignInSessionContract`); `NOTICE audit.sso.token sso.tokens.revoked` | Refresh and sessions at once; access tokens see below |
| RP-initiated logout (`/connect/logout`, `id_token_hint` + `client_id`) | The library validates the hint against the session registry (Spring Session JDBC) and ends the HTTP session; `LogoutTokenRevocation` deletes the identity's authorizations of that client; `NOTICE sso.tokens.client_revoked` | IAM session and that client's refresh tokens at once |

## 2. The access-token delay (plan R3)

An access token is a signed JWT that downstream services verify without calling this service. After any revocation above, a token that was already issued is accepted by such a service until it expires: **at most 5 minutes** (OD3-B; the policy caps the lifetime of every client at 1 h and the retired-key retention). This is the accepted bound; no shared revocation store exists (PostgreSQL only, OD4-A).

UserInfo fails at once (its authorization is deleted). This service's own resource server (chain 3, E03-T08) checks the cutoff: `TokenRevocationContract.isAccessTokenRevoked(identityId, issuedAt)` is true for a token issued before the identity's cutoff. The cutoff is the next full second after the revocation, so a token issued in the same second as the revocation is also refused (fail closed); a person who signs in again within that second gets a token that is refused until the next one.

## 3. Logout scope (plan P3)

Logout ends the shared IAM session (every client of that browser sees the next authorize request go to the sign-in page) and revokes the refresh tokens of the client that logged out. Other clients keep their refresh tokens until they expire or the client revokes them; their access tokens expire within 5 minutes. Back-channel logout to each client is not built (the library has none; needs an ADR). confirmed by user decision 2026-12-03: client-scoped revocation instead of revoking every client's tokens at logout, so that logging out of the web app does not sign a person out of the mobile app.

## 4. Callers still to be written

`revokeAllForIdentity` has no caller yet: credential and phone changes belong to E04 (MFA, OTP) and the account domain; E03-T08 adds the operator route and the cutoff check in chain 3.

## 5. Refresh tokens of browser clients (run 28, user decision 2026-12-05 (batch), item 11)

Only a browser client with the setting `settings.client.refresh-tokens` (`IAM_CLIENTS_BROWSER_<n>_REFRESH_TOKENS=true`; `market-web`, `system-web`) holds the `refresh_token` grant; any other browser client gets no refresh token. The tokens are the existing rotating, digest-at-rest ones (§1, `DigestingAuthorizationService`; reuse of a spent token revokes the authorization and records `sso.refresh_token.reuse_detected`); `/oauth2/revoke` (public client, no secret) and `/connect/logout` end the chain as in §2 and §3. Lifetime (confirmed by user decision 2026-12-05 (stack/ADR-103)): idle limit `iam.sso.browser-refresh.idle-timeout` (8 h, the client's `refreshTokenTimeToLive`; every rotation restarts it) and absolute end `iam.sso.browser-refresh.absolute-lifetime` (7 d after the authorization code was issued; `RotatingRefreshTokenGenerator` caps each new token at that moment). Taking the setting away at startup makes held tokens unusable (`invalid_grant`).
