# User decisions 2026-12-04 ~00:10 (orchestrator session 14)

Source: the user's answer in the orchestrator chat. Recorded verbatim in meaning; English.

## D1. system-web session renewal (IAM SR-01 OPEN item 1): APPROVED
- `system-web` (mnd-system-webapp, public browser client) renews silently with a ROTATING refresh token (rotation + reuse detection, OAuth 2.1 condition) to obtain fresh short-lived (10-minute) access tokens, so operators are not redirected to sign-in during active work.
- Storage: the user wrote "secure client memory (or HTTP-only, SameSite=Strict cookie)". The approved shape for the current SPA is IN MEMORY (no token in localStorage/sessionStorage). An HTTP-only cookie needs a backend-for-frontend that does not exist; it is NOT adopted now and would need its own ADR.
- Rationale (user): a 10-minute expiry without renewal forces disruptive redirects in administrative workflows; a rotating in-memory refresh token keeps UX seamless while keeping zero-trust standards.
- Supersedes the system run-3 ASSUMPTION "no refresh (10-min sessions)". IAM: no code change expected (refresh tokens already issued to public clients without `offline_access`, per the SR-01 answer); confirm rotation + reuse detection are on for `system-web` and document it.

## D2. Gateway step-up route at the IAM cutover (IAM SR-01 OPEN item 2 = system C-1): APPROVED
- As part of the E20-T02 IAM cutover, the API gateway proxies `/api/auth/step-up/**` to `mnd-iam-api`, so step-up proofs accepted by `/system/iam/**` are minted by IAM.
- Enables SYS-010 live use and SYS-021 (high-privilege actions with MFA re-verification against IAM).
- Owners: the cutover runbook (store-api E20 / iam 07-cutover) records the gateway rule; system-webapp keeps calling `/api/auth/step-up*` (no client change).

## D3. Market run 28 ASSUMPTIONs: all CONFIRMED
- Wallet-paid order recognition: an order is wallet-paid when the applied wallet credit equals (covers) the order total and no external payment record exists (`orders.js` `isPaidWithCredit`).
- The worker's Vietnamese copy for the wallet-credit mismatch refusal (`wallet.js` `WALLET_CHANGED_COPY`) is approved.
- Test data: mock order total equal to the credit for 100% wallet payments is ratified.
