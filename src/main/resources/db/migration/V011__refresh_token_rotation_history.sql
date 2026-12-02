-- E03-T04: refresh-token reuse detection. When a refresh token is rotated, the digest of the token
-- that was replaced is kept here, so a later presentation of that old token is recognised as reuse
-- and the whole authorization (the token family) is revoked. Digests only (HMAC-SHA-256, as in
-- oauth2_authorization); rows go with their authorization (ON DELETE CASCADE). Forward-only.
CREATE TABLE oauth2_refresh_token_rotated (
    token_digest     bytea       NOT NULL,
    authorization_id text        NOT NULL,
    rotated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT pk_oauth2_refresh_token_rotated PRIMARY KEY (token_digest),
    CONSTRAINT fk_oauth2_refresh_token_rotated_authorization
        FOREIGN KEY (authorization_id) REFERENCES oauth2_authorization (id) ON DELETE CASCADE,
    CONSTRAINT ck_oauth2_refresh_token_rotated_digest CHECK (octet_length(token_digest) = 32)
);

CREATE INDEX ix_oauth2_refresh_token_rotated_authorization
    ON oauth2_refresh_token_rotated (authorization_id);
