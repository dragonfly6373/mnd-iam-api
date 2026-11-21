# mnd-iam-api

Standalone identity and access management service (`com.mnd.iam`) for the mnd platform: OAuth2/OIDC single sign-on, MFA and step-up, API keys, and store- and platform-scoped authorization. It is extracted from the IAM module of `mnd-store-api`.

## Status

Scaffold built (2026-11-20, E00-T03): Java 25, Spring Boot 4.2.0, Jetty, PostgreSQL 18 tests. No domain features yet. Commands: [CLAUDE.md](CLAUDE.md#commands).

- Rules and continuity protocol: [CONTEXT.md](CONTEXT.md)
- Roadmap: [.rules/tasks/README.md](.rules/tasks/README.md)
- Decisions: [.rules/adr/INDEX.md](.rules/adr/INDEX.md)
- Charter: [.rules/docs/00_Project_Charter.md](.rules/docs/00_Project_Charter.md) (confirmed 2026-11-20)

- Plan: [IAM & SSO extraction plan](.rules/plans/iam-sso-extraction-plan.md) (confirmed 2026-11-20), with epics E01–E07

- Stack: [ADR-001](.rules/adr/001-stack-and-extraction-model.md) (approved 2026-11-20)

Next step: the baseline schema (E01-T01).
