-- mnd-iam-api V009: token signing keys (E03-T02, ADR-001 D16).
-- RS256 keys that sign access and ID tokens. The public JWK is stored in plain form (it is public and
-- JWKS must keep serving it even when private keys cannot be decrypted); the private key is stored
-- only as AES-256-GCM ciphertext under the key-encryption key IAM_SIGNING_KEY_ENCRYPTION_KEY (OD1-A).
-- Lifecycle (OD2-A): next (published, never signs) -> active (the only signing key) -> retired
-- (published until expires_at) -> expired (ciphertext deleted); revoked (ciphertext deleted at once).
-- Forward-only: never edit this file once applied; add a new migration instead.

CREATE TABLE signing_key (
    kid text NOT NULL,
    algorithm text NOT NULL,
    state text NOT NULL,
    public_jwk jsonb NOT NULL,
    -- 12-byte nonce || ciphertext || 16-byte tag; null once expired or revoked.
    private_key_ciphertext bytea,
    -- First 8 bytes of HMAC-SHA-256(KEK, 'iam-signing-kek'): tells a wrong KEK from a damaged row.
    kek_fingerprint bytea NOT NULL,
    created_at timestamp with time zone NOT NULL,
    published_at timestamp with time zone NOT NULL,
    activated_at timestamp with time zone,
    -- When the active key is due to be replaced; set on activation, moved earlier by rotateNow.
    rotation_due_at timestamp with time zone,
    retired_at timestamp with time zone,
    -- Retired keys stay in JWKS until this instant (retired_at + retired-retention).
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone,
    CONSTRAINT "PK_signing_key" PRIMARY KEY (kid),
    CONSTRAINT "CK_signing_key_kid_length" CHECK (char_length(kid) BETWEEN 1 AND 128),
    CONSTRAINT "CK_signing_key_algorithm" CHECK (algorithm = 'RS256'),
    CONSTRAINT "CK_signing_key_state" CHECK (state IN ('next', 'active', 'retired', 'expired', 'revoked')),
    -- The JWK is public only: none of the private RSA members, and its kid is the row's kid.
    CONSTRAINT "CK_signing_key_public_jwk_public_only"
        CHECK (public_jwk - ARRAY['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'] = public_jwk),
    CONSTRAINT "CK_signing_key_public_jwk_kid" CHECK (public_jwk ->> 'kid' = kid),
    CONSTRAINT "CK_signing_key_ciphertext"
        CHECK ((state IN ('expired', 'revoked')) = (private_key_ciphertext IS NULL)),
    CONSTRAINT "CK_signing_key_kek_fingerprint_length" CHECK (octet_length(kek_fingerprint) = 8),
    CONSTRAINT "CK_signing_key_active_timestamps"
        CHECK (state <> 'active' OR (activated_at IS NOT NULL AND rotation_due_at IS NOT NULL)),
    CONSTRAINT "CK_signing_key_retired_timestamps"
        CHECK (state <> 'retired' OR (retired_at IS NOT NULL AND expires_at IS NOT NULL)),
    CONSTRAINT "CK_signing_key_revoked_timestamps" CHECK (state <> 'revoked' OR revoked_at IS NOT NULL)
);

-- Exactly one signing key, at most one pre-published key: a concurrent second insert or promotion fails.
CREATE UNIQUE INDEX "UQ_signing_key_one_active" ON signing_key (state) WHERE state = 'active';
CREATE UNIQUE INDEX "UQ_signing_key_one_next" ON signing_key (state) WHERE state = 'next';
