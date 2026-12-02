package com.mnd.iam.domain.mfa.dto;

import java.time.OffsetDateTime;

/** A phone code was sent: the challenge to complete, the normalized phone, and when the code expires. */
public record PhoneVerificationRequest(String challengeId, String phoneNumber, PhoneKind kind, OffsetDateTime expiresAt) {}
