package com.mnd.iam.domain.apikey.dto;

import java.time.OffsetDateTime;

/** A key as its creator lists it: a redacted credential and the lifecycle timestamps; never the salt or the digest. */
public record ApiKeyView(String id, String title, ApiKeyType type, String redacted, OffsetDateTime lastUsedAt,
    OffsetDateTime createdAt, OffsetDateTime revokedAt) {}
