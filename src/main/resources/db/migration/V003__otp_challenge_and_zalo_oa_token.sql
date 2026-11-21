-- mnd-iam-api V003: OTP challenges, account-phone uniqueness, Zalo OA token (E01-T01, ADR-001 D15).
-- Source: mnd-store-api V031, commit d2e6085. Generated from the source file; do not retype.
-- Changes from the source: table names are unqualified (E01-T01 D1).
-- Comments below come from the source and use store-api task and ADR numbers.
-- Forward-only: never edit this file once applied; add a new migration instead.

-- E02-T07 / ADR-029: Zalo ZNS OTP engine (phone verification, new-device login, step-up).
-- Forward-only. Adds new tables and indexes; existing rows are not modified.

-- One row per OTP send. Rows are never hard-deleted by the engine: superseded or failed sends are
-- soft-deleted but still count toward the cooldown, burst, and daily limits.
CREATE TABLE auth_otp_challenge (
    id text NOT NULL,
    auth_identity_id text NOT NULL,
    purpose text NOT NULL,
    phone_e164 text NOT NULL,
    binding jsonb DEFAULT '{}'::jsonb NOT NULL,
    code_hash text NOT NULL,
    attempt_count integer DEFAULT 0 NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    consumed_at timestamp with time zone,
    channel text NOT NULL,
    provider_message_id text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT auth_otp_challenge_pkey PRIMARY KEY (id),
    CONSTRAINT "FK_auth_otp_challenge_auth_identity" FOREIGN KEY (auth_identity_id)
        REFERENCES auth_identity(id) ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT "CK_auth_otp_challenge_purpose"
        CHECK (purpose IN ('PHONE_VERIFICATION', 'NEW_DEVICE_LOGIN', 'STEP_UP')),
    CONSTRAINT "CK_auth_otp_challenge_channel" CHECK (channel IN ('ZALO_ZNS')),
    CONSTRAINT "CK_auth_otp_challenge_phone" CHECK (phone_e164 ~ '^\+[1-9][0-9]{7,14}$'),
    CONSTRAINT "CK_auth_otp_challenge_attempts" CHECK (attempt_count >= 0)
);

-- Rate-limit windows count every row (including soft-deleted) by phone and by identity.
CREATE INDEX "IDX_auth_otp_challenge_phone_created"
    ON auth_otp_challenge USING btree (phone_e164, created_at);
CREATE INDEX "IDX_auth_otp_challenge_identity_created"
    ON auth_otp_challenge USING btree (auth_identity_id, created_at);

-- An account phone belongs to at most one active identity. Contact phones
-- (entity_type = 'contact_phone') may be shared and are not covered.
CREATE UNIQUE INDEX "IDX_auth_verification_account_phone_unique"
    ON auth_verification USING btree (entity_id)
    WHERE entity_type = 'phone' AND verified_at IS NOT NULL AND deleted_at IS NULL;

-- Zalo OA token pair (ADR-029 D6). The refresh token is single-use and rotates on every refresh,
-- so the latest pair must be persisted. Values are AES-GCM encrypted by the application.
CREATE TABLE iam_zalo_oa_token (
    id text NOT NULL,
    access_token_encrypted text,
    access_token_expires_at timestamp with time zone,
    refresh_token_encrypted text NOT NULL,
    seed_fingerprint text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT iam_zalo_oa_token_pkey PRIMARY KEY (id)
);
