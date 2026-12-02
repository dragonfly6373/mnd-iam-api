package com.mnd.iam.domain.mfa.dto;

import java.time.OffsetDateTime;

/** A step-up code was sent to the verified account phone: the challenge to complete, the masked phone, the end of validity. */
public record StepUpOtpRequest(String challengeId, String maskedPhone, OffsetDateTime expiresAt) {}
