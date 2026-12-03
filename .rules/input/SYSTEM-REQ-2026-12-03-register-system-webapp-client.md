# SYSTEM-REQ: Register the system web app browser client and confirm token details

- **Type:** Change request (client registration) and Clarification
- **Requested by:** mnd-system-webapp
- **Target:** mnd-iam-api
- **Date:** 2026-12-03
- **Priority:** High (blocks only the live sign-in; the app is built against stubs meanwhile)
- **Related system task:** SYS-007 (SR-01)
- **Related backend docs:** `docs/E07-T04_CLIENT_ONBOARDING.md` §1-§2 (browser clients, row "system web app ... *unknown*"), `adr/004-sign-in-mfa-step-and-invite-acceptance.md`, `adr/008-access-token-extra-audiences.md`
- **Related decisions:** user decision 2026-12-03 (Q11) (token audience, built as IAM ADR-008), user decision 2026-12-03 (decision 25) (one base URL `/api`)

## Problem
mnd-system-webapp (the platform operations control plane) signs operators in with the authorization code flow plus PKCE against the IAM issuer and calls `/api` with the person's **access token** directly (no ID-token exchange at store-api `/auth/login`). The onboarding runbook lists this app's OIDC settings as unknown, so no client exists for it.

## Current behavior
Browser clients are registered from configuration (`IAM_CLIENTS_BROWSER_<n>_*`, `BrowserClientRegistrar`). Public client, PKCE `S256`, access token 10 minutes, refresh token 8 hours rotating, scopes `openid profile email`. With `IAM_ACCESS_TOKEN_EXTRA_AUDIENCES=store-api` a person's access token carries `aud = [<client id>, "store-api"]` (ADR-008).

## Requested change
1. A registered browser client for this app (host action, no code):
   - client id: `system-web` (suggestion; the app reads it from `VITE_OIDC_CLIENT_ID`);
   - redirect URI: exactly `https://<system origin>/auth/callback` (plus the dev origin, for example `http://localhost:5199/auth/callback`, only where IAM policy allows `localhost`);
   - post-logout redirect URI: `https://<system origin>/` (the app does not call `/connect/logout` yet; see question 3);
   - scopes: `openid profile email` (the app does not request `offline_access`);
   - `IAM_CORS_ALLOWED_ORIGINS` includes the system origin (the browser calls discovery, token and JWKS endpoints).
2. Confirm that `IAM_ACCESS_TOKEN_EXTRA_AUDIENCES=store-api` and `STORE_IAM_AUDIENCE=store-api` are set in the target environment (ADR-008), so the access token of this client is accepted by store-api on `/api/**`.

## Example
Authorization request from the app: `GET /oauth2/authorize?response_type=code&client_id=system-web&redirect_uri=https%3A%2F%2F<origin>%2Fauth%2Fcallback&scope=openid+profile+email&code_challenge=...&code_challenge_method=S256&state=...`. After the issuer's MFA and new-device pages, the app exchanges the code at `/oauth2/token` and uses `access_token` as the bearer for `GET /api/iam/me`.

## Constraints and open questions
1. **Session length:** with a 10-minute access token and no refresh the app ends the session at expiry and redirects to the issuer again (silent while the issuer session lives). Is a refresh-token renewal in the browser (rotating, held in memory only) acceptable for this client, and does the issuer issue a refresh token to a public client without `offline_access`? Until answered the app does not renew.
2. **`/iam/me` source:** the app calls `GET /api/iam/me`, which the gateway sends to store-api (decision 25 routes only `/api/system/iam/**` to IAM). Confirm that store-api's answer carries the same `platformPermissions` as IAM's once the cutover switch is on (for a token with `amr` containing `otp`).
3. **Sign-out:** is `/connect/logout` with `id_token_hint` supported for this client so the app can end the issuer session, or is client-side sign-out the intended behavior? The app currently signs out locally only.
4. **Step-up proof owner after the cutover:** store-api mints `/api/auth/step-up*` proofs, yet store `StepUpService.consume` delegates to IAM `POST /system/step-up/consume` when `store.iam.remote-step-up.enabled` is on, and IAM's `/system/iam/**` routes verify proofs from IAM's own table. Which service mints the proof the browser must send on `/api/system/iam/**`, and through which gateway path (`/api/auth/step-up*` goes to store-api today)? Needed before SYS-010 and SYS-021 go live.
