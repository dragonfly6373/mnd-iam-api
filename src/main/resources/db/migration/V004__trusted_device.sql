-- mnd-iam-api V004: trusted devices (E01-T01, ADR-001 D15).
-- Source: mnd-store-api V032, commit d2e6085. Generated from the source file; do not retype.
-- Changes from the source: table names are unqualified (E01-T01 D1).
-- Comments below come from the source and use store-api task and ADR numbers.
-- Forward-only: never edit this file once applied; add a new migration instead.

-- E02-T07 phase 2 / ADR-029 §2.5: devices trusted after a new-device OTP (or, for identities
-- without a verified account phone, registered at login per D1). Only a SHA-256 hash of the
-- device token is stored. Trust lasts 30 days, sliding on use (D7). Forward-only.
CREATE TABLE auth_trusted_device (
    id text NOT NULL,
    auth_identity_id text NOT NULL,
    device_token_hash text NOT NULL,
    label text,
    user_agent text,
    verified_by text NOT NULL,
    last_seen_at timestamp with time zone NOT NULL,
    trusted_until timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT auth_trusted_device_pkey PRIMARY KEY (id),
    CONSTRAINT "FK_auth_trusted_device_auth_identity" FOREIGN KEY (auth_identity_id)
        REFERENCES auth_identity(id) ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT "CK_auth_trusted_device_verified_by"
        CHECK (verified_by IN ('PHONE_OTP', 'UNVERIFIED_LOGIN')),
    CONSTRAINT "CK_auth_trusted_device_label_length" CHECK (char_length(label) <= 100),
    CONSTRAINT "CK_auth_trusted_device_user_agent_length" CHECK (char_length(user_agent) <= 512)
);

CREATE UNIQUE INDEX "IDX_auth_trusted_device_token_hash"
    ON auth_trusted_device USING btree (device_token_hash);
CREATE INDEX "IDX_auth_trusted_device_identity_active"
    ON auth_trusted_device USING btree (auth_identity_id, last_seen_at)
    WHERE revoked_at IS NULL AND deleted_at IS NULL;
