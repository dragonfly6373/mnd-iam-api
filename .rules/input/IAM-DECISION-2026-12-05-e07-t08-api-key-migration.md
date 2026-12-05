# IAM decision 2026-12-05: E07-T08 API-key migration (run 32 open questions 1-3, ASSUMPTIONs OD1, OD3)

Source: user answer in the orchestrator chat, 2026-12-05 (verbatim: "do all as recommended"), to IAM run 32's report
(brief `mnd-iam-api/.rules/tasks/backlog/E07-T08-api-key-migration-created-by.md`, section "Decisions Needed").

1. Build E07-T08 now -> (a) as shell + SQL (psql) under `tools/`, not a Java service.
2. An unmapped key is never re-owned automatically to a named operator -> NO; the operator decides per key.
3. The production key copy lands in a staging table first, not directly in `api_key` -> YES (rehearsal step 1 changes
   for the production run).
- ASSUMPTION OD1 (shell + psql + SQL tool) -> CONFIRMED.
- ASSUMPTION OD3 (revoked or soft-deleted source keys carried over without the creator check) -> CONFIRMED.
