-- E03-T01: tables of the authorization server (ADR-001 D3, D15).
--
-- oauth2_registered_client and oauth2_authorization_consent are the DDL of Spring Security
-- 7.2.0's authorization-server module (oauth2-registered-client-schema.sql and
-- oauth2-authorization-consent-schema.sql), with the change the library itself asks for on
-- PostgreSQL: timestamp -> timestamptz. The library's JDBC classes read and write them.
--
-- oauth2_authorization is NOT the library's table. The library stores every token value in plain
-- text; this service stores only an HMAC-SHA-256 digest of each value under IAM_TOKEN_DIGEST_KEY
-- (E03-T01 OD1-A, CONTEXT §1). Read and written only by
-- com.mnd.iam.domain.sso.repository.DigestingAuthorizationService. The device-flow columns are
-- left out: that flow is disabled (OD2-A).

CREATE TABLE oauth2_registered_client (
    id varchar(100) NOT NULL,
    client_id varchar(100) NOT NULL,
    client_id_issued_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
    client_secret varchar(200) DEFAULT NULL,
    client_secret_expires_at timestamptz DEFAULT NULL,
    client_name varchar(200) NOT NULL,
    client_authentication_methods varchar(1000) NOT NULL,
    authorization_grant_types varchar(1000) NOT NULL,
    redirect_uris varchar(1000) DEFAULT NULL,
    post_logout_redirect_uris varchar(1000) DEFAULT NULL,
    scopes varchar(1000) NOT NULL,
    client_settings varchar(2000) NOT NULL,
    token_settings varchar(2000) NOT NULL,
    PRIMARY KEY (id)
);

-- Not in the library's DDL: client_id is the lookup key of the token endpoint and must be unique.
CREATE UNIQUE INDEX uk_oauth2_registered_client_client_id ON oauth2_registered_client (client_id);

-- Only salted digests are stored (OD4-A); the application refuses anything else, this is the
-- last line of defense.
ALTER TABLE oauth2_registered_client ADD CONSTRAINT ck_oauth2_registered_client_secret_digest
    CHECK (client_secret IS NULL OR client_secret LIKE '{bcrypt}%');

CREATE TABLE oauth2_authorization_consent (
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorities varchar(1000) NOT NULL,
    PRIMARY KEY (registered_client_id, principal_name)
);

CREATE TABLE oauth2_authorization (
    id varchar(100) NOT NULL,
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorization_grant_type varchar(100) NOT NULL,
    authorized_scopes varchar(1000) DEFAULT NULL,
    -- JSON of the authorization's attributes, without the state value.
    attributes text DEFAULT NULL,
    state_digest bytea DEFAULT NULL,
    authorization_code_digest bytea DEFAULT NULL,
    authorization_code_issued_at timestamptz DEFAULT NULL,
    authorization_code_expires_at timestamptz DEFAULT NULL,
    authorization_code_metadata text DEFAULT NULL,
    access_token_digest bytea DEFAULT NULL,
    access_token_issued_at timestamptz DEFAULT NULL,
    access_token_expires_at timestamptz DEFAULT NULL,
    access_token_metadata text DEFAULT NULL,
    access_token_type varchar(100) DEFAULT NULL,
    access_token_scopes varchar(1000) DEFAULT NULL,
    oidc_id_token_digest bytea DEFAULT NULL,
    oidc_id_token_issued_at timestamptz DEFAULT NULL,
    oidc_id_token_expires_at timestamptz DEFAULT NULL,
    oidc_id_token_metadata text DEFAULT NULL,
    refresh_token_digest bytea DEFAULT NULL,
    refresh_token_issued_at timestamptz DEFAULT NULL,
    refresh_token_expires_at timestamptz DEFAULT NULL,
    refresh_token_metadata text DEFAULT NULL,
    PRIMARY KEY (id),
    CONSTRAINT fk_oauth2_authorization_registered_client FOREIGN KEY (registered_client_id)
        REFERENCES oauth2_registered_client (id) ON DELETE CASCADE,
    CONSTRAINT ck_oauth2_authorization_digest_length CHECK (
        (state_digest IS NULL OR octet_length(state_digest) = 32)
        AND (authorization_code_digest IS NULL OR octet_length(authorization_code_digest) = 32)
        AND (access_token_digest IS NULL OR octet_length(access_token_digest) = 32)
        AND (oidc_id_token_digest IS NULL OR octet_length(oidc_id_token_digest) = 32)
        AND (refresh_token_digest IS NULL OR octet_length(refresh_token_digest) = 32))
);

-- Lookups by token value go through these indexes (findByToken).
CREATE UNIQUE INDEX uk_oauth2_authorization_state_digest ON oauth2_authorization (state_digest);
CREATE UNIQUE INDEX uk_oauth2_authorization_code_digest ON oauth2_authorization (authorization_code_digest);
CREATE UNIQUE INDEX uk_oauth2_authorization_access_token_digest ON oauth2_authorization (access_token_digest);
CREATE UNIQUE INDEX uk_oauth2_authorization_id_token_digest ON oauth2_authorization (oidc_id_token_digest);
CREATE UNIQUE INDEX uk_oauth2_authorization_refresh_token_digest ON oauth2_authorization (refresh_token_digest);
CREATE INDEX ix_oauth2_authorization_client_principal ON oauth2_authorization (registered_client_id, principal_name);
