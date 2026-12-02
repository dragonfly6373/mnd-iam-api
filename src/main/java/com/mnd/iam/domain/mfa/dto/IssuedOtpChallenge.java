package com.mnd.iam.domain.mfa.dto;

import java.time.OffsetDateTime;

/** An issued challenge: its id, the phone the code went to, and the end of its validity. Never the code. */
public record IssuedOtpChallenge(String id, String phoneE164, OffsetDateTime expiresAt) {

  @Override
  public String toString() {
    return "IssuedOtpChallenge[id=" + id + ", phone=[REDACTED], expiresAt=" + expiresAt + "]";
  }
}
