# IAM decision 2026-12-05: Q14 browser access-token lifetime, Q15 API-key `created_by` at migration

Source: user answer in the orchestrator chat, 2026-12-05 (verbatim: "Q14(a), Q15(a)"), to IAM run 31 open questions 14 and 15
(`mnd-iam-api` `.rules/docs/E07-CUTOVER_REHEARSAL_CHECKLIST.md` section 9).

## Q14: browser access-token lifetime -> (a)
Keep 10 minutes for browser clients (`BrowserClientService.ACCESS_TOKEN_TTL`, admin-web / system-web / market-web).
Amend ADR-001 D16 and plan R3 to per-client lifetimes: browser clients 10 minutes, service and POS clients 5 minutes,
Mini App 15 minutes (as built). No code change. Rehearsal evidence: silent renewal with the rotating refresh token worked (10.2).

## Q15: API-key `created_by` -> (a)
The production API-key migration (store-api `api_key` rows -> IAM) maps every key's `created_by` to the IAM identity of the
same person. IAM's rule stays unchanged: `isActivePublishableKey` requires an ACTIVE IAM creator. A key whose creator has no
IAM identity is not silently accepted: the migration reports it (count and key ids, no secrets) so the operator decides
(re-create the key under an IAM operator, or have its creator sign in first). Rehearsal workaround on mnd-dev: the one dev
key's `created_by` was set by hand to the IAM administrator.
