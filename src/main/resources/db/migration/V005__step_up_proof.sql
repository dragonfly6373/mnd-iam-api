-- mnd-iam-api V005: step-up proofs (E01-T01, ADR-001 D15).
-- Source: mnd-store-api V033 (with the final action check of V042 and V044), commit d2e6085. Generated from the source file; do not retype.
-- Changes from the source: table names are unqualified (E01-T01 D1). CK_auth_step_up_proof_action is created in its final form (store-api V042 added PLATFORM_ROLE_CHANGE, V044 PAYMENT_REFUND) (E01-T01 D2).
-- Comments below come from the source and use store-api task and ADR numbers.
-- Forward-only: never edit this file once applied; add a new migration instead.

-- E02-T07 phase 3 / ADR-029 §2.6: step-up proofs. A proof is issued after a STEP_UP phone OTP
-- or, per plan decision I6, an enabled TOTP factor. It is valid for 5 minutes, bound to one
-- identity, action, and target, and consumed once. Only a SHA-256 hash of the proof is stored.
-- Forward-only.
CREATE TABLE auth_step_up_proof (
    id text NOT NULL,
    auth_identity_id text NOT NULL,
    action text NOT NULL,
    target_ref text NOT NULL,
    proof_hash text NOT NULL,
    method text NOT NULL,
    otp_challenge_id text,
    expires_at timestamp with time zone NOT NULL,
    consumed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT auth_step_up_proof_pkey PRIMARY KEY (id),
    CONSTRAINT "FK_auth_step_up_proof_auth_identity" FOREIGN KEY (auth_identity_id)
        REFERENCES auth_identity(id) ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT "FK_auth_step_up_proof_otp_challenge" FOREIGN KEY (otp_challenge_id)
        REFERENCES auth_otp_challenge(id) ON UPDATE CASCADE ON DELETE SET NULL,
    CONSTRAINT "CK_auth_step_up_proof_action" CHECK (action IN (
        'ACCOUNT_PHONE_CHANGE', 'STORE_SETTINGS_CHANGE', 'PAYMENT_METHOD_CHANGE',
        'PLATFORM_ROLE_CHANGE', 'PAYMENT_REFUND')),
    CONSTRAINT "CK_auth_step_up_proof_method" CHECK (method IN ('PHONE_OTP', 'TOTP')),
    CONSTRAINT "CK_auth_step_up_proof_otp_challenge" CHECK (
        (method = 'PHONE_OTP') = (otp_challenge_id IS NOT NULL)),
    CONSTRAINT "CK_auth_step_up_proof_target_ref_length"
        CHECK (char_length(target_ref) BETWEEN 1 AND 256),
    CONSTRAINT "CK_auth_step_up_proof_expiry" CHECK (expires_at > created_at)
);

CREATE UNIQUE INDEX "IDX_auth_step_up_proof_hash"
    ON auth_step_up_proof USING btree (proof_hash);
CREATE INDEX "IDX_auth_step_up_proof_identity_created"
    ON auth_step_up_proof USING btree (auth_identity_id, created_at);
