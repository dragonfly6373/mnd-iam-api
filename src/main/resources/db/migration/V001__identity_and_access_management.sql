-- mnd-iam-api V001: identity and access management (E01-T01, ADR-001 D15).
-- Source: mnd-store-api V001, commit d2e6085. Generated from the source file; do not retype.
-- Changes from the source: table names are unqualified (E01-T01 D1).
-- Comments below come from the source and use store-api task and ADR numbers.
-- Forward-only: never edit this file once applied; add a new migration instead.

-- Identity & Access Management
-- Split from db-schemas.sql using docs/SAD.md table groupings.

CREATE TABLE account_holder (
    id text NOT NULL,
    provider_id text NOT NULL,
    external_id text NOT NULL,
    email text,
    data jsonb DEFAULT '{}'::jsonb NOT NULL,
    metadata jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);

CREATE TABLE api_key (
    id text NOT NULL,
    token text NOT NULL,
    salt text NOT NULL,
    redacted text NOT NULL,
    title text NOT NULL,
    type text NOT NULL,
    last_used_at timestamp with time zone,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_by text,
    revoked_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT api_key_type_check CHECK ((type = ANY (ARRAY['publishable'::text, 'secret'::text])))
);

CREATE TABLE auth_identity (
    id text NOT NULL,
    app_metadata jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);

CREATE TABLE auth_mfa_factor (
    id text NOT NULL,
    auth_identity_id text NOT NULL,
    provider text NOT NULL,
    status text NOT NULL,
    provider_metadata jsonb,
    metadata jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);

CREATE TABLE auth_mfa_recovery_code (
    id text NOT NULL,
    auth_identity_id text NOT NULL,
    code_hash text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);

CREATE TABLE auth_password_reset_token (
    id text NOT NULL,
    auth_identity_id text NOT NULL,
    provider_identity_id text NOT NULL,
    entity_id text NOT NULL,
    token_hash text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);

CREATE TABLE auth_verification (
    id text NOT NULL,
    auth_identity_id text NOT NULL,
    entity_id text NOT NULL,
    entity_type text NOT NULL,
    code_provider text NOT NULL,
    verified_at timestamp with time zone,
    requested_at timestamp with time zone NOT NULL,
    provider_metadata jsonb,
    metadata jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);

CREATE TABLE invite (
    id text NOT NULL,
    email text NOT NULL,
    accepted boolean DEFAULT false NOT NULL,
    token text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    metadata jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);

CREATE TABLE invite_rbac_role (
    invite_id character varying(255) NOT NULL,
    rbac_role_id character varying(255) NOT NULL,
    id character varying(255) NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    deleted_at timestamp with time zone
);

CREATE TABLE provider_identity (
    id text NOT NULL,
    entity_id text NOT NULL,
    provider text NOT NULL,
    auth_identity_id text NOT NULL,
    user_metadata jsonb,
    provider_metadata jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);

CREATE TABLE "user" (
    id text NOT NULL,
    first_name text,
    last_name text,
    email text NOT NULL,
    avatar_url text,
    metadata jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);

CREATE TABLE user_preference (
    id text NOT NULL,
    user_id text NOT NULL,
    key text NOT NULL,
    value jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);

CREATE TABLE user_rbac_role (
    user_id character varying(255) NOT NULL,
    rbac_role_id character varying(255) NOT NULL,
    id character varying(255) NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    deleted_at timestamp with time zone
);

ALTER TABLE ONLY account_holder
    ADD CONSTRAINT account_holder_pkey PRIMARY KEY (id);

ALTER TABLE ONLY api_key
    ADD CONSTRAINT api_key_pkey PRIMARY KEY (id);

ALTER TABLE ONLY auth_identity
    ADD CONSTRAINT auth_identity_pkey PRIMARY KEY (id);

ALTER TABLE ONLY auth_mfa_factor
    ADD CONSTRAINT auth_mfa_factor_pkey PRIMARY KEY (id);

ALTER TABLE ONLY auth_mfa_recovery_code
    ADD CONSTRAINT auth_mfa_recovery_code_pkey PRIMARY KEY (id);

ALTER TABLE ONLY auth_password_reset_token
    ADD CONSTRAINT auth_password_reset_token_pkey PRIMARY KEY (id);

ALTER TABLE ONLY auth_verification
    ADD CONSTRAINT auth_verification_pkey PRIMARY KEY (id);

ALTER TABLE ONLY invite
    ADD CONSTRAINT invite_pkey PRIMARY KEY (id);

ALTER TABLE ONLY invite_rbac_role
    ADD CONSTRAINT invite_rbac_role_pkey PRIMARY KEY (invite_id, rbac_role_id);

ALTER TABLE ONLY provider_identity
    ADD CONSTRAINT provider_identity_pkey PRIMARY KEY (id);

ALTER TABLE ONLY "user"
    ADD CONSTRAINT user_pkey PRIMARY KEY (id);

ALTER TABLE ONLY user_preference
    ADD CONSTRAINT user_preference_pkey PRIMARY KEY (id);

ALTER TABLE ONLY user_rbac_role
    ADD CONSTRAINT user_rbac_role_pkey PRIMARY KEY (user_id, rbac_role_id);

CREATE INDEX "IDX_account_holder_deleted_at" ON account_holder USING btree (deleted_at) WHERE (deleted_at IS NULL);

CREATE UNIQUE INDEX "IDX_account_holder_provider_id_external_id_unique" ON account_holder USING btree (provider_id, external_id) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_api_key_deleted_at" ON api_key USING btree (deleted_at) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_api_key_redacted" ON api_key USING btree (redacted) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_api_key_revoked_at" ON api_key USING btree (revoked_at) WHERE (deleted_at IS NULL);

CREATE UNIQUE INDEX "IDX_api_key_token_unique" ON api_key USING btree (token);

CREATE INDEX "IDX_api_key_type" ON api_key USING btree (type);

CREATE INDEX "IDX_auth_identity_deleted_at" ON auth_identity USING btree (deleted_at) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_auth_mfa_factor_auth_identity_id" ON auth_mfa_factor USING btree (auth_identity_id) WHERE (deleted_at IS NULL);

CREATE UNIQUE INDEX "IDX_auth_mfa_factor_auth_identity_provider_active" ON auth_mfa_factor USING btree (auth_identity_id, provider) WHERE ((deleted_at IS NULL) AND (status = ANY (ARRAY['pending'::text, 'enabled'::text])));

CREATE INDEX "IDX_auth_mfa_factor_deleted_at" ON auth_mfa_factor USING btree (deleted_at) WHERE (deleted_at IS NULL);

CREATE UNIQUE INDEX "IDX_auth_mfa_recovery_code_auth_identity_code_hash" ON auth_mfa_recovery_code USING btree (auth_identity_id, code_hash) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_auth_mfa_recovery_code_auth_identity_id" ON auth_mfa_recovery_code USING btree (auth_identity_id) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_auth_mfa_recovery_code_deleted_at" ON auth_mfa_recovery_code USING btree (deleted_at) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_auth_password_reset_token_auth_identity_id" ON auth_password_reset_token USING btree (auth_identity_id) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_auth_password_reset_token_deleted_at" ON auth_password_reset_token USING btree (deleted_at) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_auth_password_reset_token_expires_at" ON auth_password_reset_token USING btree (expires_at) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_auth_password_reset_token_provider_identity_id" ON auth_password_reset_token USING btree (provider_identity_id) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_auth_password_reset_token_token_hash" ON auth_password_reset_token USING btree (token_hash) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_auth_verification_auth_identity_id" ON auth_verification USING btree (auth_identity_id) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_auth_verification_deleted_at" ON auth_verification USING btree (deleted_at) WHERE (deleted_at IS NULL);

CREATE UNIQUE INDEX "IDX_auth_verification_unique_auth_identity_entity_id_entity_typ" ON auth_verification USING btree (auth_identity_id, entity_id, entity_type) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_deleted_at_-85069d44" ON invite_rbac_role USING btree (deleted_at);

CREATE INDEX "IDX_deleted_at_64ff0c4c" ON user_rbac_role USING btree (deleted_at);

CREATE INDEX "IDX_id_-85069d44" ON invite_rbac_role USING btree (id);

CREATE INDEX "IDX_id_64ff0c4c" ON user_rbac_role USING btree (id);

CREATE INDEX "IDX_invite_deleted_at" ON invite USING btree (deleted_at) WHERE (deleted_at IS NOT NULL);

CREATE UNIQUE INDEX "IDX_invite_email_unique" ON invite USING btree (email) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_invite_id_-85069d44" ON invite_rbac_role USING btree (invite_id) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_invite_token" ON invite USING btree (token) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_provider_identity_auth_identity_id" ON provider_identity USING btree (auth_identity_id);

CREATE INDEX "IDX_provider_identity_deleted_at" ON provider_identity USING btree (deleted_at) WHERE (deleted_at IS NULL);

CREATE UNIQUE INDEX "IDX_provider_identity_provider_entity_id" ON provider_identity USING btree (entity_id, provider);

CREATE INDEX "IDX_rbac_role_id_-85069d44" ON invite_rbac_role USING btree (rbac_role_id) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_rbac_role_id_64ff0c4c" ON user_rbac_role USING btree (rbac_role_id) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_user_deleted_at" ON "user" USING btree (deleted_at) WHERE (deleted_at IS NOT NULL);

CREATE UNIQUE INDEX "IDX_user_email_unique" ON "user" USING btree (email) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_user_id_64ff0c4c" ON user_rbac_role USING btree (user_id) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_user_preference_deleted_at" ON user_preference USING btree (deleted_at) WHERE (deleted_at IS NULL);

CREATE INDEX "IDX_user_preference_user_id" ON user_preference USING btree (user_id) WHERE (deleted_at IS NULL);

CREATE UNIQUE INDEX "IDX_user_preference_user_id_key_unique" ON user_preference USING btree (user_id, key) WHERE (deleted_at IS NULL);

ALTER TABLE ONLY auth_mfa_factor
    ADD CONSTRAINT auth_mfa_factor_auth_identity_id_foreign FOREIGN KEY (auth_identity_id) REFERENCES auth_identity(id) ON UPDATE CASCADE ON DELETE CASCADE;

ALTER TABLE ONLY auth_mfa_recovery_code
    ADD CONSTRAINT auth_mfa_recovery_code_auth_identity_id_foreign FOREIGN KEY (auth_identity_id) REFERENCES auth_identity(id) ON UPDATE CASCADE ON DELETE CASCADE;

ALTER TABLE ONLY auth_password_reset_token
    ADD CONSTRAINT auth_password_reset_token_auth_identity_id_foreign FOREIGN KEY (auth_identity_id) REFERENCES auth_identity(id) ON UPDATE CASCADE ON DELETE CASCADE;

ALTER TABLE ONLY auth_password_reset_token
    ADD CONSTRAINT auth_password_reset_token_provider_identity_id_foreign FOREIGN KEY (provider_identity_id) REFERENCES provider_identity(id) ON UPDATE CASCADE ON DELETE CASCADE;

ALTER TABLE ONLY auth_verification
    ADD CONSTRAINT auth_verification_auth_identity_id_foreign FOREIGN KEY (auth_identity_id) REFERENCES auth_identity(id) ON UPDATE CASCADE ON DELETE CASCADE;

ALTER TABLE ONLY provider_identity
    ADD CONSTRAINT provider_identity_auth_identity_id_foreign FOREIGN KEY (auth_identity_id) REFERENCES auth_identity(id) ON UPDATE CASCADE ON DELETE CASCADE;

