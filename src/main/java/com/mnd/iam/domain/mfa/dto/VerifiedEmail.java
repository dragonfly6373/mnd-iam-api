package com.mnd.iam.domain.mfa.dto;

import java.time.OffsetDateTime;

/** An email address the identity proved to control (the caller's own address, so it is returned in full). */
public record VerifiedEmail(String verificationId, String email, OffsetDateTime verifiedAt) {}
