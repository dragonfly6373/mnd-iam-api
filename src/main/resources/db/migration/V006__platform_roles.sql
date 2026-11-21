-- mnd-iam-api V006: platform roles (E01-T01, ADR-001 D15).
-- Source: mnd-store-api V042 (without its step-up ALTERs), commit d2e6085. Generated from the source file; do not retype.
-- Changes from the source: table names are unqualified (E01-T01 D1). The ALTERs of auth_step_up_proof at the end of the source are folded into V005 (E01-T01 D2).
-- Comments below come from the source and use store-api task and ADR numbers.
-- Forward-only: never edit this file once applied; add a new migration instead.

-- E02-T15 / ADR-036 D2-D4: person-based platform roles, separate from store roles.
--
-- platform_role_permission.permission holds a PlatformPermission code. It has no CHECK
-- constraint: the catalog is defined in code and an unknown stored code fails application
-- startup (ADR-028 decision 5). platform_role_assignment.user_id holds an auth identity ID
-- (user.id = auth_identity.id) with no foreign key, as user_rbac_role does (IAM SAD).
-- The default roles are created by the application at startup, not here (ADR-036 D4).

CREATE TABLE platform_role (
    id text NOT NULL,
    code text NOT NULL,
    name text NOT NULL,
    description text,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT "PK_platform_role" PRIMARY KEY (id)
);

CREATE UNIQUE INDEX "IDX_platform_role_code_unique"
    ON platform_role USING btree (code)
    WHERE (deleted_at IS NULL);

CREATE TABLE platform_role_permission (
    platform_role_id text NOT NULL,
    permission text NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT "PK_platform_role_permission" PRIMARY KEY (platform_role_id, permission),
    CONSTRAINT "FK_platform_role_permission_role"
        FOREIGN KEY (platform_role_id) REFERENCES platform_role (id)
);

CREATE TABLE platform_role_assignment (
    user_id text NOT NULL,
    platform_role_id text NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT "PK_platform_role_assignment" PRIMARY KEY (user_id, platform_role_id),
    CONSTRAINT "FK_platform_role_assignment_role"
        FOREIGN KEY (platform_role_id) REFERENCES platform_role (id)
);

-- The per-request lookup of the caller's platform permissions (ADR-036 §4).
CREATE INDEX "IDX_platform_role_assignment_user"
    ON platform_role_assignment USING btree (user_id)
    WHERE (deleted_at IS NULL);

-- The last-manager guard counts holders per role (ADR-036 D7).
CREATE INDEX "IDX_platform_role_assignment_role"
    ON platform_role_assignment USING btree (platform_role_id)
    WHERE (deleted_at IS NULL);
