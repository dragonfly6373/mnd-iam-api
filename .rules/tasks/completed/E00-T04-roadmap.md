# E00-T04 Roadmap Confirmation

## Metadata
- **Owner:** not assigned and Claude Code
- **Branch:** `main` (no commits yet)
- **Parent Plan:** [00 Bootstrap](00-bootstrap.md); master index [README](../README.md)
- **Canonical References:** [extraction plan](../../plans/iam-sso-extraction-plan.md); epic briefs [01](../01-identity-core.md)–[07](../07-cutover.md)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md) (approved)
- **Prerequisites:** E00-T02 (ADR-001 approved 2026-11-20)
- **Status:** approved (autopilot, user decision 2026-12-02)

## Objective

The plan and the draft epics E01–E07 were written on 2026-11-20 from the recommended answers. This task checks them against ADR-001, adjusts what the actual answers change (plan §2 "Epics affected"), marks the plan and the epics confirmed, and selects the first product task to activate. It also confirms the input mapping (plan §6) for the E00-T01 processing summary.

**Excluded:** activating or implementing any product task.

## Decisions Needed
- **OD1.** Which task to activate first after the scaffold. Recommended: E01-T01 (start of the M1 critical path).

## Review Against ADR-001 (2026-11-20)

| Check | Result |
| --- | --- |
| Plan §2 answers vs ADR-001 D15–D21 | Match; no epic changes from the decisions themselves |
| Java 25, Spring Boot 4.2.x, Jetty, no Lombok (D1–D9) | Affect only E00-T03 |
| Three security chains (D13) | **Gap:** chains 1 and 2 belonged to E03-T01 and E03-T03, but chain 3 (the stateless REST API) had no task, so E02 and E05 HTTP routes could not authenticate callers. **Fix:** new task E03-T08; E02-T01…T04 and E05-T01 routes depend on it; E02 builds its services and contracts first. |
| Libraries named in tasks (D7, D14, D16, D18, D6) | E03-T02 RS256; E03-T03 Thymeleaf, Spring Session JDBC, OAuth2 Client; E04-T01 Spring Security 7 multi-factor support; E06-T04 PostgreSQL 18 |
| Input mapping (plan §6) | Unchanged; the [processing summary](../../docs/IAM_SSO_SADD_PROCESSING_SUMMARY.md) records it |
| Task IDs | No ID removed or reused; E03-T08 is new |

**First tasks (OD1, recommended):** E00-T03 (scaffold) next, because every product task needs it; then E01-T01 (baseline schema), the start of the M1 critical path. E06-T01 and E06-T02 can follow the scaffold in parallel.

**Confirmation (2026-11-20):** the user replied "confirmed": the roadmap, OD1 (E00-T03, then E01-T01), and keeping the input file marked processed, because the immutable ADR-001 links to it (conflict decision CD1 in the roadmap).

## Acceptance Criteria
- [x] Every ADR-001 decision is reflected in the plan §2 and the affected epics; changed tasks keep their IDs or are marked removed (IDs are never reused).
- [x] Plan and epics change status from DRAFT to CONFIRMED with the date and approver.
- [x] `.rules/tasks/README.md` lists the confirmed epics with entry dependencies.
- [x] Local links checked.

## Implementation Steps
- [x] Compare ADR-001 with the plan §2 assumption table.
- [x] Update the affected epics and the plan; record each change in plan §10.
- [x] Present the confirmed roadmap and the first task for approval.

## Session Notes & Progress Ledger
### 2026-11-20 (Session 1)
- **Verified:** documentation only.
- **Changes:** brief created; the draft roadmap it confirms already exists.
- **Next:** wait for ADR-001.

### 2026-11-20 (Session 2)
- **Verified:** documentation only; local Markdown links outside `reference/` checked with a Python script.
- **References Consulted:** ADR-001; plan §2–§5; epics 01–07.
- **Changes:** brief moved from `backlog/` to `active/`; review table above; E03-T08 added; epics 02–06, roadmap index, and plan updated (see plan §10).
- **Blockers/Decisions:** the user's confirmation of the roadmap, the first-task order (OD1), and removal of the input file.
- **Next:** on confirmation, set the plan and epics to CONFIRMED, remove the input file and redirect its links, then close E00-T04 for review.

### 2026-11-20 (Session 2, confirmation)
- **Verified:** documentation only; local links checked with a script.
- **Changes:** plan and epics 01–07 CONFIRMED; roadmap index without draft markers, with the next-task order and conflict decision CD1; input file and input README marked processed; bootstrap epic, `CLAUDE.md`, `README.md` status lines.
- **Blockers/Decisions:** none.
- **Next:** user review of E00-T01, E00-T02, E00-T04; activation of E00-T03 on the user's approval.

### 2026-12-02 (Autopilot review, run 1)
- **Decision:** approved under the "user decision 2026-12-02" autopilot rule (pre-approved gates, branch `sandbox/main` only).
- **Verified:** documentation task; roadmap confirmed by the user 2026-11-20; all criteria ticked.
- **Next:** none; the brief moves to `completed/`.
