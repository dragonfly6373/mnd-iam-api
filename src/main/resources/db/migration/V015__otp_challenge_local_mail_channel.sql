-- E01-T04: catch-up with mnd-store-api V062 (ADR-055 D6 there). Forward-only.
-- Widens the channel CHECK of auth_otp_challenge from V003 (store-api V031) to the two values
-- store-api accepts. Existing rows ('ZALO_ZNS') stay valid.
-- 'LOCAL_MAIL' is a dev-only sink channel in store-api; this service ships no such delivery
-- (user decision 2026-12-03: widen the constraint for schema parity, keep the sink dev-only).
ALTER TABLE public.auth_otp_challenge
    DROP CONSTRAINT "CK_auth_otp_challenge_channel";
ALTER TABLE public.auth_otp_challenge
    ADD CONSTRAINT "CK_auth_otp_challenge_channel"
        CHECK (channel IN ('ZALO_ZNS', 'LOCAL_MAIL'));
