# User decisions 2026-12-04 ~11:55 (orchestrator session 15): S3c, market inventory, open assumptions

Source: the user's answer in the orchestrator chat to the open list after market runs 31-32. Quoted where it adds detail.

## 1. S3c default carrier owner: Option A APPROVED (store)
- OMS (`modules.oms`) owns `default_carrier_id`, built when non-stall store shipping is introduced (phase 2). E07-T33 stays
  parked with the owner decided; record "user decision 2026-12-04 (S3c owner = OMS)".

## 2. Market inventory and web standards
- HSTS and CSP CONFIRMED, with a CHANGE: `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
  (the market ADR-022 assumption had NO `preload`), "and a strict Content-Security-Policy at the API Gateway / Nginx reverse
  proxy edge". Market: update the web image header value and replace the ADR-022 ASSUMPTION markers (CSP list, form-action,
  Permissions-Policy, no reporting, Zalo host CSP, no COOP) with "confirmed by user decision 2026-12-04"; record that HSTS is
  also enforced at the edge (host config). System (SYS-033): no change needed; TLS/HSTS stay at the gateway edge.
  CAUTION recorded for the user: `preload` only takes effect after submission to the browser preload list and is hard to
  undo; every subdomain must serve HTTPS.
- First-paint CLS tolerance <= 0.001 CONFIRMED (market run 29 ASSUMPTION).
- Deferred to PHASE 2: non-stall carrier logistics, the loyalty points engine, versioned exchanges/claims. Phase 1 = local
  residential market commerce (self-delivery with flat fee, stall pickup, wallet credit, direct QR / COD).
- Host E02-T08 live execution: run on physical Zalo hardware right after the host Zalo App Secret Key rotation.

## 3. Assumptions confirmed
- Store: rate-limit tiers CONFIRMED (60 unauthenticated / 300 publishable key / 600 authenticated / 10 auth-OTP-checkout per
  minute). Fee cap and fee permission: NEEDS CLARIFICATION (the user wrote "Daily fee override capped at 1,000,000 VND per
  action" and "Guarded under `platform.pricing.manage`"; the open assumption was the STALL SELF-DELIVERY fee (ADR-093 D4,
  max 1,000,000 VND, permission `localmarket.manage` = stall staff set their own fee). Asked the user ~11:55; do not change
  code until answered.
- System: 401 renew-and-retry-once CONFIRMED (SYS-044); no automatic redirect to MFA setup after sign-in CONFIRMED (SYS-045,
  CTA / manual navigation).
- Market: one extra tap at a stall with a non-zero self-delivery fee CONFIRMED (ADR-032 D3); payment choice not persisted
  across reloads CONFIRMED (run 32).
- IAM: the 3 remaining javadoc ASSUMPTION markers (`EmailVerificationContract`, `EmailVerificationService`,
  `PlatformRolePermissionService`) CONFIRMED as written.
