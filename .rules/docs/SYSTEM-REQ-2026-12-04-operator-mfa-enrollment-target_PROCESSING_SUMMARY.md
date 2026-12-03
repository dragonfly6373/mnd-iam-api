# Processing summary: SYSTEM-REQ-2026-12-04-operator-mfa-enrollment-target (SR-02)

Input: `.rules/input/SYSTEM-REQ-2026-12-04-operator-mfa-enrollment-target.md` (original in `/contracts/iam-requests/processed/`). Answer: `processed/SYSTEM-REQ-2026-12-04-operator-mfa-enrollment-target.ANSWER.md`.

| Item | Disposition |
|---|---|
| Fact: what exists | No enrollment page; three JSON routes on chain 3 (person token). Answered. |
| Fact: accepted tokens, token without a factor | Person access token; no MFA claim required; accepted. Answered; code unchanged (no fact in code was wrong). |
| Fact: browser access | Chain 3 has no CORS; same-origin through the gateway only. Answered. |
| Choice of target (issuer page / admin route / system app builds it) and gateway routing of `/api/auth/mfa/**` | **OPEN (needs user decision).** Recommendation: option 3 plus the gateway rule. No ADR, no code. |
| "Sign out and sign in again" wording | Confirmed (ADR-004 D4; chain-1 gate asks for the TOTP code on the next authorize); wording suggested. |
