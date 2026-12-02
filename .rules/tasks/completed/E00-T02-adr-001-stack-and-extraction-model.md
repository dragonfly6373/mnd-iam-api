# E00-T02 ADR-001: Stack and Extraction Model

## Metadata
- **Owner:** not assigned and Claude Code
- **Branch:** `main` (no commits yet)
- **Parent Plan:** [00 Bootstrap](00-bootstrap.md); [extraction plan](../../plans/iam-sso-extraction-plan.md); master index [README](../README.md)
- **Canonical References:** [charter](../../docs/00_Project_Charter.md) (confirmed); [processing summary](../../docs/IAM_SSO_SADD_PROCESSING_SUMMARY.md); [E00-T01 approval record](../completed/E00-T01-process-iam-sso-sadd.md#approval-record-2026-11-20)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md) (APPROVED 2026-11-20); [ADR index](../../adr/INDEX.md)
- **Prerequisites:** E00-T01 (OD1–OD11 answered 2026-11-20; ready for review)
- **Status:** approved (autopilot, user decision 2026-12-02)

## Objective

Write `.rules/adr/001-stack-and-extraction-model.md` from the user's answers to E00-T01 OD1–OD11 and get it approved. It fixes: runtime and library versions; the domain list under `com.mnd.iam` (plan §3); the data and id model (OD2); the token and permission model (OD3); infrastructure (OD4, OD7); API keys and machine clients (OD5); OTP and step-up (OD6); the cutover model (OD8); primary sign-in (OD10); and the sign-in UI technology (OD11). It also names the test stack (for example PostgreSQL tests through Testcontainers or a Compose database) and the boundary-test library.

**Excluded:** build files and code (E00-T03); decisions P1–P7 of the plan, which belong to later tasks.

## Decisions Needed
- None beyond E00-T01 OD1–OD11. Library versions are checked against what is current when the ADR is written, not taken from the input.

## Acceptance Criteria
- [x] ADR-001 follows the [ADR template](../../adr/INDEX.md) and cites each finding (F1–F16) it relies on.
- [x] Each decision lists its options, the answer, and its logging, security, and personal-data consequences (ADR checklist).
- [x] `INDEX.md` lists ADR-001 with its status; next number becomes 002.
- [x] Charter (`CONTEXT.md` §1, with explicit user instruction, and `.rules/docs/00_Project_Charter.md`) matches the ADR.
- [x] The user approves the ADR; the approval is recorded in its §5.

## Implementation Steps
- [x] Read the answered E00-T01 brief and the plan's §2 assumption table.
- [x] Check current stable versions of Spring Boot, Spring Authorization Server, and Spring Security (2026-11-20; ADR-001 §1).
- [x] Draft ADR-001; update the index.
- [x] Present it for approval; record the approval; update the charter.
- [x] If any answer differs from the plan's assumptions, list the affected epics for E00-T04 (none differ; Java 25 and the library lines touch only E00-T03).

## Session Notes & Progress Ledger
### 2026-11-20 (Session 1)
- **Verified:** documentation only.
- **Changes:** brief created from the extraction plan.
- **Next:** wait for E00-T01.

### 2026-11-20 (Session 2)
- **Verified:** documentation only. Web searches on 2026-11-20 for the current Spring Boot, Spring Security, authorization-server, Jetty, PostgreSQL, and Testcontainers status; sources cited in ADR-001 §1. Spring Security 7.2 GA and the exact version that Spring Boot 4.2.0 manages were not confirmed; the scaffold records the resolved versions. Local links checked with a script.
- **References Consulted:** E00-T01 brief (F1–F16, approval record), processing summary, extraction plan, reference IAM SAD §9, §13, §14.
- **Changes:** brief moved from `backlog/` to `active/`; new `.rules/adr/001-stack-and-extraction-model.md` (PROPOSED); `INDEX.md` updated; bootstrap epic link updated.
- **Blockers/Decisions:** approval of ADR-001 and answers to Q1 (Java 25), Q2 (Spring Boot 4.2), Q3 (Jetty), Q4 (no Lombok).
- **Next:** record the approval in ADR-001 §5, update the charter, then hand over to E00-T04 and E00-T03.

### 2026-11-20 (Session 2, approval)
- **Verified:** documentation only; local links checked with a script.
- **Changes:** ADR-001 status APPROVED with the approval record (§5) and answered Q1–Q4; `INDEX.md`; `CONTEXT.md` §1 runtime baseline and domain list, and the charter, updated as ADR-001 §3 states (the user approved that consequence with the ADR); E00-T03 and E00-T04 prerequisites marked met; roadmap, bootstrap epic, plan, `CLAUDE.md`, `README.md` status lines.
- **Blockers/Decisions:** none.
- **Next:** user review; then E00-T04 (confirm the roadmap) or E00-T03 (scaffold), on the user's choice.

### 2026-12-02 (Autopilot review, run 1)
- **Decision:** approved under the "user decision 2026-12-02" autopilot rule (pre-approved gates, branch `sandbox/main` only).
- **Verified:** documentation task; ADR-001 approved 2026-11-20 and cited by every later task; all criteria ticked.
- **Next:** none; the brief moves to `completed/`.
