package com.mnd.iam.domain.sso.dto;

import java.time.Instant;

/**
 * Public metadata of a signing key (E03-T02 OD6-A). Never carries key material: no private key,
 * ciphertext, or key-encryption-key fingerprint.
 */
public record SigningKeyView(
    String kid,
    String algorithm,
    SigningKeyState state,
    Instant createdAt,
    Instant publishedAt,
    Instant activatedAt,
    Instant rotationDueAt,
    Instant retiredAt,
    Instant expiresAt,
    Instant revokedAt) {}
