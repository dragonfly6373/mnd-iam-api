-- First platform administrator's staff profile (user decision 2026-12-05 (C5), E07-T02 section 4).
-- Repeatable: Flyway runs it again when this file or the placeholder values change. The values come from
-- the environment (spring.flyway.placeholders.iam_bootstrap_admin_id / _email, set from IAM_BOOTSTRAP_ADMIN_ID
-- and IAM_BOOTSTRAP_ADMIN_EMAIL); no id or email is kept in this repository. Either one empty means no-op.
-- The values are put between single quotes: an id or email with a quote is not supported (generated ids and
-- ordinary addresses have none). Flyway does not replace placeholders inside dollar-quoted text.
-- Idempotent: an existing row (also a soft-deleted one) is never touched. The platform-admin role itself is
-- granted by the startup verifier from IAM_RBAC_BOOTSTRAP_PLATFORM_ADMINS.
INSERT INTO "user" (id, email)
SELECT '${iam_bootstrap_admin_id}', '${iam_bootstrap_admin_email}'
WHERE '${iam_bootstrap_admin_id}' <> '' AND '${iam_bootstrap_admin_email}' <> ''
ON CONFLICT (id) DO NOTHING;
