-- mnd-iam-api V013: delivery ledger (outbox) of one-time codes (E04-T02, user decision 2026-12-02).
-- Written in the same transaction as the challenge, before the adapter is called, so a restart between the two leaves
-- a PENDING row that the sweep job abandons. It never holds a code (a code is persisted only as an HMAC in
-- auth_otp_challenge.code_hash). Forward-only: never edit this file once applied.
CREATE TABLE otp_delivery_outbox (
    id text NOT NULL,
    challenge_id text NOT NULL,
    channel text NOT NULL,
    adapter text NOT NULL,
    status text NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    failure_class text,
    sent_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT otp_delivery_outbox_pkey PRIMARY KEY (id),
    CONSTRAINT "FK_otp_delivery_outbox_challenge" FOREIGN KEY (challenge_id)
        REFERENCES auth_otp_challenge(id) ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT "CK_otp_delivery_outbox_status" CHECK (status IN ('PENDING', 'SENT', 'FAILED', 'ABANDONED')),
    CONSTRAINT "CK_otp_delivery_outbox_attempts" CHECK (attempts >= 0)
);

CREATE INDEX "IDX_otp_delivery_outbox_challenge" ON otp_delivery_outbox USING btree (challenge_id);
CREATE INDEX "IDX_otp_delivery_outbox_pending" ON otp_delivery_outbox USING btree (created_at) WHERE status = 'PENDING';
