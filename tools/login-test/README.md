# Static login test page (development only)

`index.html` is a dependency-free OIDC client of `mnd-iam-api` for manual smoke tests (E03-T09): authorization code with PKCE, ID and access token claims, UserInfo, refresh with rotation, reuse of an old refresh token, revocation, and RP-initiated logout. No build step, no third-party script (a Content-Security-Policy `meta` tag allows only its inline code and connections to `http://localhost:8081` / `http://127.0.0.1:8081`; edit it if the issuer differs). Tokens are kept in memory only; `sessionStorage` holds only `state`, `nonce`, and the code verifier between the redirect and the callback, and is cleared then. It is never packaged into the service and must never be pointed at a production issuer.

## Run it

1. **Database and service** (dev profile; reads a git-ignored `.env`, `IAM_DB_PASSWORD` is required):

   ```bash
   export JAVA_HOME=/data/tools/java/openjdk-25.0.2
   ./run.sh dev
   ```

   The `dev` profile (`src/main/resources/application-dev.properties`) registers, at startup only:
   - the public client `login-test` (PKCE, redirect URIs `http://localhost:5173/` and `http://127.0.0.1:5173/`, `authorization_code` and rotating `refresh_token`), via `iam.dev.login-test-client.enabled`;
   - CORS for `http://localhost:5173` and `http://127.0.0.1:5173`;
   - the upstream provider `mock` and `iam.self-registration.enabled=true`, so a first sign-in with any subject creates its identity.

   With the `prod` profile `iam.dev.login-test-client.enabled=true` and any provider named `mock` or on a local/private address stop startup (`CRITICAL sso.startup.failed`).

2. **The mock upstream provider** ([ADR-002](../../.rules/adr/002-mock-upstream-oidc-provider.md), image pinned to 7.0.1; port bound to loopback):

   ```bash
   docker run --rm -p 127.0.0.1:8090:8080 ghcr.io/navikt/mock-oauth2-server:7.0.1
   ```

   Its sign-in form asks for a subject and optional claims (add `email` and `email_verified` if you want them in the ID token). Invented values only.

3. **Serve the page on its own origin** (a different origin is deliberate: it exercises the CORS allow-list):

   ```bash
   python3 -m http.server 5173 -d tools/login-test
   ```

   Open `http://localhost:5173/`, press **Discovery**, then **Sign in**.

## Manual checklist ([plan §6](../../.rules/plans/static-login-test-plan.md))

- Sign in: the ID token shows `sub`, `iss`, `aud`, `nonce`; the access token shows the claims of the [claims contract](../../.rules/docs/02-2_SAD_Token_Claims.md); **UserInfo** answers.
- Edit the `state` in the callback URL before it loads (or replay the callback URL): the page rejects a wrong state; the server rejects a reused code.
- **Refresh** shows a new refresh token; **Reuse the old refresh token** is rejected and the grant is revoked (`WARNING sso.refresh_token.reuse_detected` in the service log).
- **Revoke**, then **Sign out**: the next **Sign in** asks for the identity again.
- Serve the page from another port (for example 5174): the token request is blocked by CORS.
- After the callback `sessionStorage` is empty, the URL has no `code`, and `localStorage` is untouched (browser dev tools).
- The service log shows no token, code, or code verifier.
