# DECISION 2026-12-04 (session 19): IAM cutover checklist questions, notification release gate questions, store ADR-102 questions

Source: the user, answering the orchestrator in chat (session 19). All as recommended. Quote as "user decision 2026-12-04 (cutover Qn)", "(gate Qn)" or "(ADR-102 Qn)".

## IAM cutover rehearsal checklist (mnd-iam-api `.rules/docs/E07-CUTOVER_REHEARSAL_CHECKLIST.md` §9)
- Q1: IAM runs on `mnd-dev` with the `prod` profile (real Google upstream).
- Q2: self-registration ON only for the BUYER clients (buyer web, Zalo Mini App); the admin and system clients are invitation/provisioning only.
- Q3a: after the switch the Zalo Mini App signs in by calling IAM DIRECTLY (token exchange at IAM `/oauth2/token` through the gateway; the Zalo Mini App origin is added to IAM CORS). mnd-market-application gets a task to move from store-api `/auth/zalo-mini-app` to it (behind a switch, default OFF until the cutover); store-api's `/auth/zalo-mini-app` is retired with its IAM module (E20-T05).
- Q3b: after the switch the web apps (admin, system, market buyer web) call store-api with the IAM ACCESS token (its `aud` includes `store-api`, Q11 = a); store-api `/auth/login` (ID token, one audience) is NOT part of the IAM path. Each web app gets a small task behind its cutover switch where it still depends on `/auth/login`.
- Q4: the IAM issuer has its own host name (not a path under the gateway).
- Q5: the first client registrations go through the system webapp's client-provisioning screen (SYS-022, admin TASK-036 moved there by ADR-002 B). Orchestrator note: SYS-022 is not built yet; build it now behind the cutover flag so the rehearsal can use it; fallback for the rehearsal: the documented manual call with an administrator bearer token and a TOTP step-up proof.
- Q6 (host fact found by the orchestrator, not a decision): the central API gateway is nginx, image `mnd/api-gateway:dev`, source `/data/Projects/canhan/e-commerce/api-gateway/` (dev template `templates-dev/auth.conf.template` mounted at `/etc/nginx/templates/auth.conf.template`), started from `/data/Projects/canhan/e-commerce/docker-compose.yml` + `docker-compose.dev.yml`.
- Q7 (fact): the store-api setting for the Zalo Mini App secret key is `ZALO_MINI_APP_SECRET_KEY` (`iam.zalo-mini-app.secret-key`); IAM's is `IAM_ZALO_MINI_APP_SECRET_KEY`. Rotate at the start of the rehearsal and set both.
- Q8: gateway rules for the other `/auth/**` routes served by IAM (`phone-verification`, `email-verification`, `identity-link`, `devices`) are added at the cutover.
- Q9: with the notification switch OFF, the rehearsal skips the OTP/email delivery checks and uses TOTP.
- Q10: the first platform administrator needs one manual `INSERT` (accepted, documented in the checklist).
- Q11: when `STORE_IAM_DIRECTORY_SEND_OWNER` is turned ON, store-api re-sends every active store with its owner ONCE (store task if not built).
- Q12: covered by checklist steps 2.2 / 3.2 (`IAM_TRUSTED_PROXIES`).

## mnd-notification-api release gate worksheet (E08-T01)
- Gate Q1: with one SMTP provider, checklist item 14 (failover) is proven by the item-10 fallback hop; record it as such.
- Gate Q2: items 12 and 13 pass with dev-key tokens, pending an IAM-issued token in the B1 rehearsal (follow-up recorded).
- Gate Q3: the ZNS OTP template text stays as drafted; the user verifies brand-name rules in the Zalo ZNS console.

## mnd-store-api ADR-102 (warehouse operations)
- Q1 (D1): warehouse staff get `inventory.manage` only when the store grants it to its warehouse role; no new IAM code.
- Q2 (D5): the pack gate `store.warehouse.pick-required` defaults to OFF.
- Q3 (D2): the location scope stays a store-side table until the IAM extraction.
- Q4: the items list and detail stay unfiltered by location (use `/inventory-levels?locationId=` for strict views).
- D7: polling targets 10 s (lists) / 30 s (stock levels) with ETag / If-Match. `identityId` = the IAM user id shown in `holderUserIds`: CONFIRMED.
