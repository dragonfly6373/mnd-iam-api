package com.mnd.iam.domain.mfa.dto;

import java.time.OffsetDateTime;

/** The only time the TOTP secret and its {@code otpauth://} URI leave the service; {@code toString} redacts both. */
public record TotpEnrollment(String factorId, String secret, String otpauthUri, OffsetDateTime expiresAt) {

  @Override
  public String toString() {
    return "TotpEnrollment[factorId=" + factorId + ", secret=[redacted], expiresAt=" + expiresAt + "]";
  }
}
