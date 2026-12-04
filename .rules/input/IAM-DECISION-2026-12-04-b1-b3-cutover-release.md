# DECISION 2026-12-04 (session 19): B1 IAM cutover, B2 notification release, B3 payment gateways

Source: the user, answering the orchestrator in chat (session 19): "B1 a, N=30; B2 a + ZNS OTP template now; B3 a". Quote as "user decision 2026-12-04 (B1/B2/B3)".

## B1: IAM sign-in cutover = option (a): rehearse now on the non-production stack `mnd-dev`, set the production date after the rehearsal passes. N = 30.
- Basis: no production users (P6, 2026-12-03), so the cutover before launch is the cheapest one (empty IAM database, everyone signs in again).
- The orchestrator prepares ONE consolidated rehearsal checklist (owner: mnd-iam-api, from E07-T02 / E07-T03 / E07-T04 runbooks + store E20-T02 + every client's configuration: admin, system, market web and Mini App). The user runs it on `mnd-dev` (host-only steps). The production date is fixed by the user after the rehearsal passes.
- Until the rehearsal passes, work that stays OFF behind a switch may be built now (e.g. store E15-T15, store E20-T06 invitations). Tasks parked "until the IAM cutover" by S5 (store E10-T02/T03) are unparked only after the rehearsal passes.
- Q13 N = 30 days: store E15-T15 expires superseded `customer_account_holder_identity` rows not seen for 30 days. It is no longer blocked on the date: build it now behind its switch, default OFF, N = 30 as the configured default (P30D). Turning the job ON is part of the cutover.

## B2: notification-api release = option (a): the release gate E08-T01 is APPROVED to run now in non-production; the flip (E08-T03) only after the IAM cutover (B1); removal (E08-T04/T05) only after the verification window, as ADR-004 D6/D7.
- E08-T01: run the RELEASE.md checklist on `mnd-dev` with the production image and real or sandbox providers. Item 10 may pass on the email fallback while the ZNS template is under review (ADR-004 D2, Q8).
- ZNS OTP template: APPLY NOW. The user submits the OTP template in the Zalo OA / ZNS console; mnd-notification-api drafts the submission (content, parameter name matching `NOTIFICATION_ZALO_OTP_CODE_PARAM`, sample values, purpose). Launch on email fallback until Zalo approves it.
- The user provides SMTP credentials, VAPID keys, Zalo OA app id/secret, a FRESH OA refresh token (the one pasted in chat 2026-12-04 is treated as exposed), the approved template id, and caller API keys directly into env files (never in chat).
- E08-T02 (data migration), E08-T03 (flip) follow B1; the final user approval line of the checklist (item 19) is given after the gate evidence is in.

## B3: payment gateways (store E07-T07) = option (a)
- Phase 1 payment stays direct VietQR to the stall + cash (built, gated). No provider merchant account, contract or paid service now.
- BUILD now, against fakes only (no live provider): E07-T07-A (COD adapter and provider SPI), E07-T07-E (self-delivery selection persistence), E07-T07-G (COD state and order handoff), E07-T07-H (idempotent capture/refund and settlement), E07-T07-I (acceptance tests and operator docs for what is built).
- PARKED: E07-T07-B (VNPAY/ZaloPay/MoMo adapters) until the user has a merchant account; E07-T07-D (GHTK/GHN carrier COD webhooks) phase 2 (S8); E07-T07-F (provider administration) with B.
