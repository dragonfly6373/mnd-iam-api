-- mnd-iam-api V002: store-scoped roles (E01-T01, ADR-001 D15).
-- Source: mnd-store-api V030, commit d2e6085. Generated from the source file; do not retype.
-- Changes from the source: table names are unqualified (E01-T01 D1).
-- Comments below come from the source and use store-api task and ADR numbers.
-- Forward-only: never edit this file once applied; add a new migration instead.

-- E02-T09 / ADR-028 §3.2: per-store roles made of code-defined permissions.
--
-- store_id is a scalar reference to storeconfig's store (no cross-module FK); IAM validates it
-- through its IamStoreDirectory port, implemented by storeconfig.
--
-- The V001 assignment tables are unchanged: user_rbac_role.rbac_role_id and
-- invite_rbac_role.rbac_role_id hold a store_role.id, and the store is derived from the role.
--
-- store_role_permission.permission holds an IAM permission code. It has no CHECK constraint:
-- the catalog is defined in code and an unknown stored code fails application startup.
-- updated_at is added beyond ADR-028 §3.2 so the table follows the audited soft-delete
-- convention (re-adding a removed permission restores its row).

CREATE TABLE store_role (
    id text NOT NULL,
    store_id text NOT NULL,
    code text NOT NULL,
    name text NOT NULL,
    description text,
    created_by text,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT store_role_pkey PRIMARY KEY (id)
);

CREATE UNIQUE INDEX "IDX_store_role_store_code_unique"
    ON store_role USING btree (store_id, code)
    WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_store_role_store_id"
    ON store_role USING btree (store_id)
    WHERE (deleted_at IS NULL);

CREATE TABLE store_role_permission (
    store_role_id text NOT NULL,
    permission text NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT store_role_permission_pkey PRIMARY KEY (store_role_id, permission),
    CONSTRAINT "FK_store_role_permission_store_role"
        FOREIGN KEY (store_role_id) REFERENCES store_role (id)
);

CREATE INDEX "IDX_store_role_permission_permission"
    ON store_role_permission USING btree (permission)
    WHERE (deleted_at IS NULL);

