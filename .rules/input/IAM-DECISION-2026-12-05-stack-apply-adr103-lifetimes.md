# DECISION 2026-12-05: mnd-dev IAM layer applied, store ADR-103, refresh lifetimes (session 19)

**Decided by:** the user, 2026-12-05 (all recommended options).
**Recorded by:** the orchestrator. Replace every matching "ASSUMPTION (needs user confirmation)" marker with "confirmed by user decision 2026-12-05 (stack/ADR-103)".

## Host stack (mnd-dev, `/data/Projects/canhan/e-commerce/`)
1. **APPLIED (2026-12-05):** the IAM cutover rehearsal layer drafted by the orchestrator is now on the host: `docker-compose.iam.yml`, `docker/dev/iam/iam-db.sql`, `api-gateway/templates-dev/iam.conf.template`, `api-gateway/snippets-dev/iam-routes-{off,on}.conf`; patches to `dev.sh`, `api-gateway/generate-ssl.sh`, `api-gateway/templates/default.conf.template`; `.env.dev` gains `GATEWAY_IAM_DOMAIN=iam.mnd.localhost`, `GATEWAY_SYSTEM_DOMAIN=system.mnd.localhost`, `IAM_GATEWAY_ROUTES=off`. Nothing was started. The layer is inactive until `IAM_REHEARSAL=on`.
2. **Google redirect URI:** the user tries `https://iam.mnd.localhost:8443/login/oauth2/code/google` in the Google console first. Only if Google refuses it, the orchestrator drafts an `sslip.io` issuer name with a new local CA.
3. **Browser client ids CONFIRMED:** `admin-web` (0), `system-web` (1), `market-web` (2), as registered by the applied layer.
4. **admin-web post-logout URI:** `<admin origin>/` is registered by the layer (`IAM_CLIENTS_BROWSER_0_POST_LOGOUT_REDIRECT_URIS`, derived by `dev.sh`), matching what admin TASK-059 sends. The checklist step 2.4 already names it; no operator action beyond running the layer.

## Store (mnd-store-api)
5. **ADR-103 assumptions CONFIRMED:** name "Self-delivery", estimate `2-3` days, VAT-exclusive zero amount; a shipping address is still needed for the tax destination; D7 removes the synthetic snapshot entry (clients read `GET /carts/{id}/shipping`).
6. **Q1 CONFIRMED:** self-delivery is offered on non-stall (ordinary) carts too, as built.
7. **Q2 CONFIRMED:** E07-T07-B/D/F (carrier quote fetch, option list, selection) stay parked.

## IAM (mnd-iam-api)
8. **Refresh-token lifetimes CONFIRMED for now:** idle `PT8H`, absolute `P7D`; revisit after the rehearsal.
9. **Reminder (correction of 2026-12-05 batch item 11):** `system-web` keeps refresh tokens (user decision 2026-12-04 D1, `IAM_CLIENTS_BROWSER_1_REFRESH_TOKENS=true`); only `admin-web` gets none. The checklist line "admin and system get none for now (open: `system-web` ...)" must say so.

## Market (mnd-market-application)
10. **ADR-037 CONFIRMED:** D8 best-effort revoke at `<issuer>/oauth2/revoke` on sign-out (no `/connect/logout`); D7 `429`/`503` retry after 30 s keeping the session; lifetimes as item 8.

## System webapp (mnd-system-webapp)
11. **Reminder:** record the correction in item 9 (system-web keeps silent renewal with refresh tokens).
