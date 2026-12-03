-- E04-T07: adds the step-up action IDENTITY_LINK to CK_auth_step_up_proof_action (V005).
-- Departs from mnd-store-api schema parity on purpose (user decision 2026-12-03, Q15): store-api's
-- ADR-049 D4 names the action, and this service builds the link flow. Forward-only; existing rows stay valid.
ALTER TABLE auth_step_up_proof
    DROP CONSTRAINT "CK_auth_step_up_proof_action";
ALTER TABLE auth_step_up_proof
    ADD CONSTRAINT "CK_auth_step_up_proof_action" CHECK (action IN (
        'ACCOUNT_PHONE_CHANGE', 'STORE_SETTINGS_CHANGE', 'PAYMENT_METHOD_CHANGE',
        'PLATFORM_ROLE_CHANGE', 'PAYMENT_REFUND', 'IDENTITY_LINK'));
