-- E02-T07: the permission audit read behind GET /system/iam/platform-roles/audit (IAM-REQ admin TASK-032 slice c,
-- user decision 2026-12-03 (F)). One append-only row per change of a platform role: an assignment granted or revoked,
-- a permission added to or removed from a role. History starts at this migration; earlier changes exist only as
-- audit.rbac.platform_role log lines. IDs only, never names or e-mail addresses. No foreign keys: the history of a
-- deleted role or identity stays readable. Not one of the 22 baseline tables.
CREATE TABLE platform_role_audit (
    id text NOT NULL,
    at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    action text NOT NULL,
    platform_role_id text NOT NULL,
    role_code text NOT NULL,
    user_id text,
    permission text,
    actor_user_id text NOT NULL,
    CONSTRAINT "PK_platform_role_audit" PRIMARY KEY (id),
    CONSTRAINT "CK_platform_role_audit_action"
        CHECK (action IN ('granted', 'revoked', 'permissionAdded', 'permissionRemoved')),
    CONSTRAINT "CK_platform_role_audit_subject"
        CHECK ((action IN ('granted', 'revoked') AND user_id IS NOT NULL AND permission IS NULL)
            OR (action IN ('permissionAdded', 'permissionRemoved') AND permission IS NOT NULL AND user_id IS NULL))
);

CREATE INDEX "IDX_platform_role_audit_at" ON platform_role_audit USING btree (at DESC, id DESC);
CREATE INDEX "IDX_platform_role_audit_role" ON platform_role_audit USING btree (platform_role_id);
CREATE INDEX "IDX_platform_role_audit_user" ON platform_role_audit USING btree (user_id);
