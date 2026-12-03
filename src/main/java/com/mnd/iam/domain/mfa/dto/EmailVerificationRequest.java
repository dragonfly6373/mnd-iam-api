package com.mnd.iam.domain.mfa.dto;

import java.time.OffsetDateTime;

/** A verification code was emailed: the verification to complete, the address in masked form, and the expiry. */
public record EmailVerificationRequest(String verificationId, String maskedEmail, OffsetDateTime expiresAt) {}
