-- E03-T07: revocation of everything an identity holds (credential, MFA, or account-phone change; admin action).
-- One row per identity: access tokens issued before revoked_before are refused by this service's own resource
-- server (chain 3, E03-T08) and UserInfo. Refresh tokens and authorizations are deleted outright; this row only
-- covers the access tokens that were already issued (plan R3: a downstream service that verifies the JWT alone
-- accepts such a token until it expires, at most 5 minutes). Replaces the input's iam_token_blacklist. Forward-only.
CREATE TABLE iam_token_revocation (
    auth_identity_id text        NOT NULL,
    revoked_before   timestamptz NOT NULL,
    reason           text        NOT NULL,
    CONSTRAINT pk_iam_token_revocation PRIMARY KEY (auth_identity_id)
);
