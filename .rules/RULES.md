# Agent Governance & Continuity Protocol

> **`.rules/RULES.md`**: this copy of [CONTEXT.md](../CONTEXT.md) is for agents that start inside `.rules/`, as in `mnd-store-api/.rules/RULES.md`; its links are relative to `.rules/`. It adds the reference map (§3) and records the directory tree as of E03-T04 (2026-12-02). **If the two files disagree, `CONTEXT.md` governs.** Update this file when `CONTEXT.md` or the verified directory tree changes.

Adapted on 2026-11-20 from the `mnd-store-api` protocol. The charter below was confirmed on 2026-11-20 by the E00-T01 decisions OD1–OD11 ([charter](docs/00_Project_Charter.md)); library versions and the domain list are fixed by [ADR-001](adr/001-stack-and-extraction-model.md) (approved 2026-11-20).

## 1. Project Charter

- **Project Name:** mnd-iam-api (`com.mnd.iam`).
- **Core Goal:** Extract the IAM domain of `mnd-store-api` (`com.mnd.store.modules.iam`) into a standalone identity service that is the central authority for authentication, single sign-on (OAuth2/OIDC), MFA and step-up, API keys, and store- and platform-scoped authorization for every mnd client (market, admin, and system web apps, mobile apps, POS terminals) and for downstream services.
- **Runtime Baseline ([ADR-001](adr/001-stack-and-extraction-model.md)):** Java 25 LTS, Spring Boot 4.2.x (Maven wrapper), Spring Security 7 with its authorization-server module, embedded Jetty 12.1, Spring Data JPA/Hibernate, Flyway, PostgreSQL 16+ (18 in tests and Compose), Thymeleaf for the sign-in pages, Spring Session JDBC; tests with JUnit, Testcontainers, and ArchUnit; no Lombok, no H2. Patch versions are pinned in the build file. PostgreSQL is the only infrastructure (OD4): Redis and Redis Streams are **not** part of the baseline until an approved ADR adds them. Verify the build file before assuming a library is available.
- **Active Master Roadmap:** [Epic Implementation Index](tasks/README.md), with task IDs such as `E00-T01`.
- **Source system:** `mnd-store-api` is the system of record for IAM until cutover. Its applied migrations, `IamSecurityContract`, store and platform permission catalogs, and IAM ADRs (ADR-025, 028, 029, 036, 038 there) are evidence of what must be preserved. Read them only through the paths a task names; never change that repository from here.
- **Invariants and Non-Goals:**
    - Use `com.mnd.iam` packages with `api`, `dto`, `model`, `repository`, and `service` slices per owning domain (`identity`, `authentication`, `sso`, `rbac`, `mfa`, `apikey` under `com.mnd.iam.domain`, ADR-001 D12). Controllers handle DTO validation and HTTP boundaries; services own business rules; repositories handle persistence. An automated boundary test enforces this once code exists.
    - Domains never use another domain's repositories; cross-domain work goes through owning service contracts and DTOs. Keep `common` infrastructure-only and health probes independent of domain services. Never return JPA entities from public APIs.
    - Preserve the source system's identifiers, permission codes, and security semantics unless an approved ADR and a reviewed data migration change them. Do not infer key types, role models, or status values from the input's example DDL.
    - Schema changes use forward-only Flyway migrations (`V0NN__description.sql`, starting at `V001` in this repository). Never edit an applied migration or rely on Hibernate schema generation.
    - Primary sign-in is federated to upstream providers; no local password storage or password grant until an approved ADR adds them (OD10). OTP is never a passwordless credential.
    - Secret API keys have no store scope (store-api ADR-038 D8); store-bound machine access uses OAuth2 client credentials (OD5).
    - Secrets are stored only as salted digests or encrypted values; comparisons are constant-time. Never log, return, or persist in plain text a password, token, OTP code, API key secret, signing key, or recovery code.
    - Default to database-backed workflows and notifications (an outbox plus scheduled retry), as in the source system. Do not add a message broker, cache, API gateway, or unlisted framework without an approved ADR.
    - Inspect only explicitly supplied context, task references, and the smallest owning implementation/test needed for the current task. Do not scan unrelated files or sibling repositories autonomously.
    - **Log every step and function with the nine-level severity model** (GCP `DEFAULT`, `DEBUG`, `INFO`, `NOTICE`, `WARNING`, `ERROR`, `CRITICAL`, `ALERT`, `EMERGENCY`), as in the source system's logging plan (§5.3 there).
      - **Who logs what:** every public service function and every workflow, integration, scheduler, or webhook step logs its outcome. Controllers delegate logging to services.
      - **Level by outcome:**
        - entry and diagnostics at `DEBUG`;
        - routine success at `INFO`;
        - significant success (credential, MFA, key, role, or grant change; token issuance policy change; audit event) at `NOTICE`;
        - a degraded dependency or rejected security-relevant input (bad signature, authentication failure, lockout, rate limit, step-up failure) at `WARNING`; ordinary client validation rejections (`4xx`) at `INFO`;
        - a contained failure at `ERROR`;
        - inconsistent identity or grant data, or sign-in down for everyone, at `CRITICAL`;
        - a person must act now (for example a signing key compromised or missing) or data is lost, at `ALERT`;
        - the whole service is unusable, at `EMERGENCY`. Any new use of `EMERGENCY` needs reviewer approval.
      - **How:** SLF4J with severity markers for the four extra levels (`DEFAULT`/`NOTICE` on `info`, `CRITICAL`/`ALERT`/`EMERGENCY` on `error`), delivered by the scaffold task. Security and grant events go to `audit.<domain>.<topic>` loggers. Never log secrets, tokens, OTP codes, signatures, raw bodies, or unmasked personal data (email, phone). A normal "no result" outcome is never `WARNING`.
      - **Production shows only `NOTICE` and above**, so anything an operator needs there must be `NOTICE` or higher.
- **Ultimate Success Criteria:** Standards-compliant OAuth2/OIDC sign-in shared by every client; downstream services verify tokens without calling this service per request; store- and platform-scoped permissions equivalent to the source system; auditable security events; a reversible, data-preserving cutover from `mnd-store-api`; restart-safe workflows; compatible migrations.

## 2. Information Hierarchy and Anti-Pattern Rule

Use this normative authority order, subject to higher-priority tool/platform instructions and explicit current user direction:

1. Approved local ADRs and task-specific specifications, when present and applicable.
2. The [master roadmap and conflict decisions](tasks/README.md), the selected epic, and the specifications in `.rules/docs/`.
3. The source system's applied IAM schema, contracts, and approved IAM ADRs in `mnd-store-api`, for behavior that must be preserved.
4. Existing source, configuration, tests, and migrations in this repository as evidence of what currently exists, not proof that requirements are satisfied.
5. Other workspace documentation, session notes, and unprocessed inputs, which may be historical or outdated.

Resolve conflicting normative documents through the roadmap's explicit decisions or a new approved ADR; do not silently choose a product policy. Do not infer relationships, key types, status values, or installed infrastructure from diagrams, examples, or images alone.

## 3. Directory Topology, Permissions, and References

### Current Workspace

```text
mnd-iam-api/
|-- CONTEXT.md        # This governance and continuity document
|-- CLAUDE.md         # Claude Code entry point; imports this file, adds commands/architecture
|-- README.md         # Project overview and status
|-- pom.xml           # Maven build (ADR-001); run through ./mvnw on JDK 25
|-- mvnw, .mvn/       # Maven wrapper
|-- run.sh            # Build/test/dev launcher (JDK 25; test structures; postgres group; dev defaults)
|-- .env.example      # Environment variable names (no values)
|-- .gitignore
|-- src/main/java/com/mnd/iam/
|   |-- Application.java
|   |-- common/       # infrastructure only: api (envelope), exception, logging, persistence,
|   |                 #   config/logging, config/security (the last, deny-by-default chain; E03-T01)
|   |-- health/       # Health probes, independent of domains
|   `-- domain/       # identity, authentication, sso, rbac, mfa, apikey (ADR-001 D12)
|                     #   sso: config (chain 1, tokens, CORS), repository (client, authorization, digest, signing-key stores),
|                     #        service (issuer check, signing keys, client policy)
|                     #   authentication: config (chain 2), service (federated sign-in), api (sign-in page)
|-- src/main/resources/
|   |-- application.properties, application-prod.properties
|   |-- logback-spring.xml, templates/ (Thymeleaf sign-in page; E03-T03)
|   `-- db/migration/ # Flyway SQL: V001-V006 baseline from store-api (E01-T01), then this repo's own
|                     #   (V007 store directory, E01-T03; V008 authorization server, E03-T01; V009 signing keys, E03-T02; V010 Spring Session, E03-T03; V011 refresh-token rotation, E03-T04)
|-- src/test/java/com/mnd/iam/    # Tests: architecture (boundary), testsupport (LogCapture), ...
|-- src/test/java/com/mnd/archfixture/  # Boundary-rule fixtures (good/bad), outside the scanned package
|-- src/test/resources/schema-parity/   # Expected store-api IAM schema snapshot and table list
|-- src/test/resources/config/          # Test-only issuer and token digest key (E03-T01); never used outside tests
|-- tools/schema-parity/          # Regenerates the snapshot from store-api's migrations (Docker)
|-- tools/rbac-parity/            # Regenerates the store permission fixtures from store-api's source (E02-T05)
`-- .rules/           # Governance, specs, decisions, and work tracking (see below)
```

Scaffold delivered by E00-T03 (2026-11-20); tree last verified after E03-T04 and E02-T05 (2026-12-02). Update this tree after each verified package move.

### `.rules/` Structure

```text
.rules/
|-- RULES.md              # This protocol for agents starting in .rules/ (CONTEXT.md governs)
|-- docs/                 # Normative specifications (living; edit within task scope)
|   |-- 00_Project_Charter.md   # Charter and scope, confirmed through E00-T01
|   |-- 02-N_SAD_<Domain>.md    # Per-domain architecture specs (added as domains are defined)
|   `-- *_PROCESSING_SUMMARY.md # Record of how an input proposal became ADRs/tasks
|-- adr/                  # Architecture Decision Records (append-only)
|   |-- INDEX.md          #   Catalog, status, integration matrix, ADR template
|   `-- NNN-<slug>.md     #   One decision per file; next number = highest + 1
|-- tasks/                # Work tracking
|   |-- README.md         #   MASTER ROADMAP: epic index, conflict decisions, dependencies
|   |-- NN-<epic>.md      #   Open epic briefs with E##-T## task checklists
|   |-- active/           #   Detailed briefs for activated tasks (E##-T##-<slug>.md)
|   |-- backlog/          #   Optional staged briefs for the immediate phase
|   `-- completed/        #   Archived briefs and epics whose tasks are verified complete
|-- plans/                # Focused sub-plans linked from an owning epic
|-- reference/            # Read-only snapshots of other repositories' documents (evidence, not authority)
|   `-- mnd-store-api/    #   IAM SAD, IAM ADRs, OTP plan (see its README for the source commit)
`-- input/                # Unprocessed proposals and product specs. NOT authority.
```

Input lifecycle: a proposal in `.rules/input/` is evaluated, then dispositioned into an ADR (approved/deferred/rejected), spec updates in `docs/`, and task briefs; a `*_PROCESSING_SUMMARY.md` records the mapping. Remove the input file only after its spec, ADR, and implementation plan exist. Until processed, input files establish no requirements or approval.

### Reference Map

- [Project charter](docs/00_Project_Charter.md): goal, scope, and the E00-T01 decisions OD1–OD11.
- [Identity schema SAD](docs/02-1_SAD_Identity_Schema.md): the baseline tables kept identical to store-api, and their quirks.
- [ADR index](adr/INDEX.md): [ADR-001](adr/001-stack-and-extraction-model.md) stack, layout, security chains, token and data model; [ADR-002](adr/002-mock-upstream-oidc-provider.md) mock upstream OIDC provider; [ADR-003](adr/003-store-directory.md) store directory and the call-direction rule D0.
- [IAM & SSO extraction plan](plans/iam-sso-extraction-plan.md): milestones M1–M4, critical path, decisions P1–P7; [static login test plan](plans/static-login-test-plan.md) (E03-T09).
- [Source-system snapshot](reference/mnd-store-api/README.md): read-only copies of store-api's IAM SAD, IAM ADRs, and OTP plan, at the commit its README names. Evidence, not authority.
- [Migration directory](../src/main/resources/db/migration) and [runtime configuration](../src/main/resources/application.properties): Flyway runs at startup; Hibernate only validates. Secrets come from the environment (see `../.env.example`, names only).

Use only explicitly supplied paths. Never expose credentials from configuration or logs.

### Governance and Continuity Storage

- [CONTEXT.md](../CONTEXT.md): governance; change only with explicit human instruction.
- [Specifications](docs): mutable; preserve documented decisions and update only within authorized scope.
- [Tasks](tasks): mutable roadmap and epic checklists. Preserve existing epic/task IDs when recording progress.
- [ADRs](adr/INDEX.md): append-only. Approved records are immutable and superseded by a new numbered record; add every new ADR to `INDEX.md`.
- `.rules/tasks/active/`: detailed briefs for activated tasks. Work on at most one per engineer/branch at a time; the brief's **Status** field distinguishes `active` from `backlog`/`ready`.
- `.rules/tasks/completed/`: write-once archive. Move a brief or epic here only after explicit user approval, and update its links.
- `.rules/local.env`: optional local-only configuration (git-ignored). Never commit secrets.

The optional paths above are conventions, not claims that the files exist. Do not create an empty management hierarchy or move existing records only to match a template.

## 4. Session Lifecycle Protocols

### 0. New AI Session Bootstrap

Claude Code loads `CLAUDE.md` (which imports this file) automatically. Other agents should be pointed at this file first. Then load context in this order, stopping as soon as the task is clear:

| Step | Read | Purpose |
|---|---|---|
| 1 | `CONTEXT.md` (this file) | Rules, authority order, invariants |
| 2 | `.rules/tasks/README.md` | Roadmap position, epic dependencies, conflict decisions |
| 3 | `.rules/tasks/active/<task>.md` or `.rules/tasks/NN-<epic>.md` | The selected task, its ledger, and last checkpoint |
| 4 | `.rules/adr/INDEX.md` → only the ADRs the task cites | Binding decisions and contracts |
| 5 | Cited `.rules/docs/` sections | Domain contracts and assumptions |
| 6 | Owning module code and nearest test | Current behavior |

Do not read `.rules/input/`, `*_PROCESSING_SUMMARY.md`, or unrelated epics unless the task requires it.

Kick-off prompts (copy and fill in):

```text
# Resume a task
Read CONTEXT.md and .rules/tasks/README.md.
Resume <E##-T##> from <.rules/tasks/active/... or epic path>.
Report the last verified checkpoint and blockers, then continue the next recorded step.

# Start a new task
Read CONTEXT.md and .rules/tasks/README.md.
Activate <E##-T##> from <epic path>; create an active brief from the §6A template,
emit the startup statement, and wait for approval before implementing.

# Process an input proposal
Read CONTEXT.md and .rules/adr/INDEX.md.
Evaluate .rules/input/<file> against the roadmap and existing ADRs; draft the next-numbered ADR,
spec updates, and task briefs, and record the mapping in a *_PROCESSING_SUMMARY.md.

# Maintenance / question (no task)
Read CONTEXT.md. Maintenance: <description>. Touch only <paths>.
```

### A. Session Startup

1. **Absorb Core Context:** Read this document and identify the selected task, master roadmap, owning module, and applicable references.
2. **Check Needed Environment:** Resolve only task-required prerequisites. Do not read or print secrets.
3. **Inspect Workspace State:** Check the branch and worktree with `git status`; inspect `git diff --stat` when changes exist. Preserve unrelated/uncommitted user changes; do not reset or revert them.
4. **Locate the Task:** Resume the designated active brief if one exists. Otherwise use the user-selected task ID. If several active tasks are plausible and the user has not selected one, ask. Do not activate unrelated work automatically.
5. **Ascend to the Parent Plan:** Read the referenced epic and master index for dependencies, phase context, ownership, and verification gates. Unchecked tasks or existing directories do not prove a prerequisite is complete.
6. **Load Context Progressively:** Read only referenced specs/ADRs and the nearest relevant implementation/test. State one falsifiable local hypothesis and a focused check before editing.
7. **Emit a Startup Statement:** Before implementation, summarize exactly:
     - **Charter Anchor:** one sentence tying the deliverable to the project goal.
     - **Roadmap Position:** selected epic, phase, and prerequisite status, or an explicitly requested maintenance task.
     - **Immediate Action:** task ID or maintenance label, active step, and first concrete operation.

### B. Verification During Work

- Run the cheapest behavior-scoped check immediately after a substantive edit, then the relevant integration/boundary gates. Repair the same slice before expanding scope.
- Use the focused, full, and PostgreSQL test commands that `CLAUDE.md` defines once the scaffold exists. Confirm test prerequisites first; a skipped or blocked gate is not a passing gate.
- For code changes, confirm that each new or changed function and step logs at the §1 severity for each outcome. Where a severity is operator-relevant (`NOTICE` and above, or any security event), assert it with a log-capture test. Check that no secret or unmasked personal data is logged.
- For documentation-only work, check local links, task/reference consistency, and diagnostics. Do not claim tests passed when they were not run.
- Never run destructive tests or unreviewed migrations against production or shared live data. Record failures and unavailable infrastructure honestly.

### C. Session Teardown and Checkpointing

1. **Update Checklists:** Mark only verified criteria/steps complete. Update the parent epic checkbox only once the full task meets its checks.
2. **Append a Dated Ledger Entry:** Record exact commands/results, consulted references, changed files, blockers/deviations, decisions, and the immediate next step in the task's ledger.
3. **Persist Discoveries:** Update relevant living docs within scope. Record durable decisions as new ADRs; obtain approval for decisions that change scope, ownership, or explicit constraints.
4. **Request Review Before Retirement:** Distinguish ready-for-review from user-approved completion. Move a brief to `.rules/tasks/completed/` only after explicit user approval.
5. **Archive Completed Epics:** Once every task in an epic is verified complete, move its brief to `.rules/tasks/completed/` and update its link in the roadmap.
6. **Reassess the Parent Roadmap:** Propose necessary changes; apply only routine in-scope corrections independently. Ask before inserting scope, changing constraints, or removing required work.
7. **Assess Continuity Before Another Task:** State whether to continue this conversation or start a fresh session, and ask before activating the next task.

## 5. Planning and Decomposition Protocol

1. **Ground the Work:** Read the supplied specs and selected epic; inspect source only as needed. Record missing product policies explicitly instead of guessing.
2. **Maintain Specifications and Decisions:** Update the relevant document in `.rules/docs/` for living contracts. Use an approved new ADR for durable trade-offs or departures from the roadmap.
3. **Maintain the Master Plan:** Keep the epic index as the master roadmap and the selected epic as its work breakdown.
4. **Decompose Immediate Work:** Reuse existing `E##-T##` IDs. Create detailed briefs only for the immediate phase or a necessary prerequisite.
5. **Make Each Task Executable:** Include owner/branch, parent epic, source specs/ADRs, prerequisites, deliverable, acceptance criteria, steps, verification, and a progress ledger. Use "not assigned"/"unknown" where facts are not available.
6. **Respect Boundaries:** Planning does not authorize implementation, new frameworks, external repositories, or activation of the next task.

## 6. File Templates

### A. Task Brief

Location: `.rules/tasks/backlog/<task-id>-<slug>.md` or `.rules/tasks/active/<task-id>-<slug>.md`.

```markdown
# <E##-T##> <Task Title>

## Metadata
- **Owner:** <verified engineer identity or not assigned> and <agent name>
- **Branch:** <verified branch>
- **Parent Plan:** <path to epic; master index .rules/tasks/README.md>
- **Canonical References:** <applicable .rules/docs paths>
- **Local Specs & ADRs:** <applicable paths; none if no ADR exists>
- **Prerequisites:** <task IDs/contracts with verified status>
- **Status:** <backlog | active | blocked | ready for review | approved>

## Objective
<Exact deliverable, owning module, and explicit exclusions.>

## Decisions Needed
- **OD1.** <question, options, recommendation>

## Acceptance Criteria
- [ ] <Observable positive behavior and focused verification>
- [ ] <Negative/concurrency/replay behavior where applicable>
- [ ] <Required boundary or migration gate>
- [ ] <Logging: each new or changed function and step logs at its nine-level severity (§1); operator-relevant events are test-asserted; no secrets or unmasked personal data>

## Implementation Steps
- [ ] <Read referenced contract and nearest owning implementation/test>
- [ ] <State local hypothesis and discriminating check>
- [ ] <Implement the smallest slice and run focused validation>
- [ ] <Run required gates and update relevant contracts/progress>

## Session Notes & Progress Ledger
### YYYY-MM-DD (Session N)
- **Verified:** <exact commands, environment, and results; blocked/skipped gates>
- **References Consulted:** <specs, ADRs, source/test evidence>
- **Changes:** <files, contracts, and migrations>
- **Blockers/Decisions:** <issues, policy decisions, approval requirements>
- **Next:** <exact next operation or user review>
```

### B. Focused Plan or Epic Extension

Use an existing epic when suitable. Create a sub-plan in `.rules/plans/` only when a deliverable needs its own coordinated breakdown; link it from the owning epic.

```markdown
# Plan: <Initiative Name>

## 1. Scope & References
- **Owner:** <verified engineer identity or not assigned> and <agent name>
- **Parent Roadmap/Epic:** <index and epic paths>
- **Objective:** <macro deliverable>
- **Boundaries:** <owner, exclusions, and approved scope>
- **Canonical References:** <applicable specifications>
- **Associated ADRs:** <approved records or none>

## 2. Dependency Graph & Critical Path
- <required contracts/task IDs and entry criteria>

## 3. Work Breakdown Structure
- [ ] <task ID or scoped sub-step>: <deliverable and spec pointer>

## 4. Phase Verification Gates
- **Entry Criteria:** <verified prerequisites>
- **Exit Criteria:** <behavioral, regression, and operational gates>

## 5. Decisions & Progress
- <dated evidence, blockers, approved adjustments, and next action>
```
