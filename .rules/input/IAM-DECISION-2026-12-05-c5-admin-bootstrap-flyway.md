# DECISION 2026-12-05 (session 19): first platform administrator through a Flyway migration (cutover checklist step 4.2 / C5)

Source: the user, in chat: "C5 should define insert command in flyway migration". Quote as "user decision 2026-12-05 (C5)". Supersedes cutover Q10 (= a, manual SQL) for the `"user"` row.

- The staff profile row of the first platform administrator (`INSERT INTO "user" (id, email)`) is written by a Flyway migration, not by hand.
- Constraints the orchestrator added (no product change): the identity id exists only after the person's first sign-in, and an email in the repository is personal data. So the migration holds NO id or email: values come from Flyway placeholders set by environment, e.g. `iam_bootstrap_admin_id` and `iam_bootstrap_admin_email` (`SPRING_FLYWAY_PLACEHOLDERS_IAM_BOOTSTRAP_ADMIN_ID` / `..._EMAIL`, or IAM's own property names mapped to them). Empty placeholders = no-op. Idempotent (`ON CONFLICT (id) DO NOTHING`), safe on every start.
- Preferred form: a repeatable migration `R__platform_admin_bootstrap.sql`. The worker must prove (test) that it runs again when only the placeholder values change (Flyway checksum behaviour); if it does not, implement the same contract as a Flyway Java callback/migration with the same settings, and say why.
- Operator flow: first sign-in -> read the id from `NOTICE audit.authentication.login ... authIdentity=<id>` -> set the two placeholders and `IAM_RBAC_BOOTSTRAP_PLATFORM_ADMINS=<id>` -> restart. No manual SQL. Update E07-T02 runbook section 4 and the cutover checklist step 4.2.
- Never log the email; the id only at the existing audit level.
