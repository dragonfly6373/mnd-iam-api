# ADR-005: Trusting a Device Needs the User's Explicit Choice

**Status:** APPROVED (2026-12-03, by the user: "user decision 2026-12-03", rule C; B confirmed with it). Amends the E04-T04 design that [ADR-004](004-sign-in-mfa-step-and-invite-acceptance.md) left open ("trusted devices (E04-T04, later)") and departs on one point from store-api ADR-029 D1; ADR-004 itself is not edited.
**Date:** 2026-12-03
**Scope:** `mfa` (trusted devices), `authentication` (chain 2 device page, chain 1 gate)
**Related ADRs:** store-api ADR-029 D1, D2, D7 (reference copy under `.rules/reference/mnd-store-api/adr/`)
**Related tasks:** E04-T04

## 1. Decisions

| # | Decision |
|---|---|
| D1 | A device becomes trusted (a row in `auth_trusted_device` and the `IAM_DEVICE` cookie) **only** when the user explicitly chooses it. The choice is a checkbox "Trust this device for 30 days" on the new-device page, **unticked by default**. |
| D2 | Passing the phone code without ticking the choice lets the current session continue (session attribute, this identity only) but stores nothing and sets no cookie; a new session or browser is asked again. |
| D3 | A person with no verified account phone is never asked and no device is registered: nothing could be verified, and the former automatic `UNVERIFIED_LOGIN` registration was a trust the user never chose. (Departs from store-api ADR-029 D1, which registers the device unverified. Rows of that kind copied from store-api stay valid for the check and never skip a phone code once a phone is verified.) |
| D4 | A TOTP success does not register a device (confirmed by user decision 2026-12-03, B). |

## 2. Consequences

- `TrustedDeviceContract.check` never registers; `completeChallenge(..., trustDevice)` returns the device only when ticked.
- The `UNVERIFIED_LOGIN` value stays in the V004 CHECK (the baseline equals store-api's); this service no longer writes it.
