# Epic 00: Bootstrap

## Scope

Turn the input SADD into a confirmed charter and ADR-001, then scaffold an empty, testable `com.mnd.iam` service with its boundary and logging gates. Master index: [README](../README.md).

## Tasks

- [x] **E00-T01: Process the IAM & SSO SADD.** Evaluate the [input](../../input/IAM-SSO-SADD-2026-11-20.md) against the source system (`mnd-store-api` IAM), record findings and decisions, update the charter, and write a `*_PROCESSING_SUMMARY.md`. **Done** (approved 2026-12-02, autopilot) ([brief](E00-T01-process-iam-sso-sadd.md)); OD1–OD11 answered 2026-11-20, charter confirmed, [processing summary](../../docs/IAM_SSO_SADD_PROCESSING_SUMMARY.md) written.
- [x] **E00-T02: ADR-001 stack and extraction model.** Record the approved answers to E00-T01 as ADR-001 (stack, data model, token and permission model, infrastructure, cutover, primary sign-in, sign-in UI). Needs E00-T01. **Done** (approved 2026-12-02, autopilot) ([brief](E00-T02-adr-001-stack-and-extraction-model.md)); [ADR-001](../../adr/001-stack-and-extraction-model.md) approved 2026-11-20..
- [x] **E00-T03: Scaffold.** Maven build, `com.mnd.iam` layout, health probes, the boundary test (ArchUnit), logging with the nine severities and audit loggers, a log-capture test helper, the response envelope, and the `CLAUDE.md` command section. Needs ADR-001. **Done** (approved 2026-12-02, autopilot) ([brief](E00-T03-scaffold.md)); `./mvnw -B verify` passes, 39 tests, 0 skipped..
- [x] **E00-T04: Roadmap.** Confirm the draft [extraction plan](../../plans/iam-sso-extraction-plan.md) and epics E01–E07 against ADR-001, adjust them, and pick the first product task. Needs E00-T02. **Done** (approved 2026-12-02, autopilot) ([brief](E00-T04-roadmap.md)); roadmap confirmed 2026-11-20..

## Verification Gates

- **Exit:** charter confirmed; ADR-001 approved; scaffold builds and its tests (boundary, logging) pass with skips reported; roadmap lists the first epics.

## Session Notes

- **2026-11-20:** epic created at repository initialization. E00-T01 blocked on the specification link.
- **2026-11-20:** the user supplied a NotebookLM share link (`notebooklm.link.google/PiTwsVMTanmi`, a notebook artifact). It redirects to `notebook.google.com/…/artifact/…` and then to Google sign-in, so its content could not be read. E00-T01 stays blocked until the content is supplied as text or a file (export or paste), or the notebook is shared publicly.
- **2026-11-20:** the user pasted the notebook's content: an IAM & SSO microservice SADD. The project was renamed from the provisional `mnd-notebook` to `mnd-iam-api`; the input is saved in `.rules/input/`; E00-T01 activated.
- **2026-11-20:** extraction plan and draft epics E01–E07 written (user request); backlog briefs for E00-T02, E00-T03, E00-T04 created. E00-T01 now has OD10–OD11.
- **2026-11-20:** OD1–OD11 answered (all recommended). E00-T01 ready for review; E00-T02 is next.
- **2026-11-20:** ADR-001 approved (Java 25, Spring Boot 4.2.x, Jetty, no Lombok). E00-T03 and E00-T04 can start.
- **2026-11-20:** roadmap confirmed (E00-T04). Remaining in this epic: E00-T03.
- **2026-11-20:** scaffold built (E00-T03): Java 25, Spring Boot 4.2.0, Jetty 12.1.15; boundary, logging, and PostgreSQL 18 tests pass. Every E00 task is ready for review. Exit gate met pending the user's review.
