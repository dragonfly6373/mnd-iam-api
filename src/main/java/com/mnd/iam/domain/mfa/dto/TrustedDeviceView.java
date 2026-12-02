package com.mnd.iam.domain.mfa.dto;

import java.time.OffsetDateTime;

/** A trusted device as its owner sees it in {@code GET /auth/devices}; never the token or its hash. */
public record TrustedDeviceView(String id, String label, String userAgent, String verifiedBy, OffsetDateTime lastSeenAt,
    OffsetDateTime trustedUntil, OffsetDateTime createdAt) {}
