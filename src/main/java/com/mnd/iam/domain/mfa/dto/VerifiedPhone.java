package com.mnd.iam.domain.mfa.dto;

import java.time.OffsetDateTime;

/** A verified phone of one identity (store-api {@code VerifiedPhone}); owning modules store {@code verificationId}. */
public record VerifiedPhone(String verificationId, String phoneNumber, PhoneKind kind, OffsetDateTime verifiedAt) {}
