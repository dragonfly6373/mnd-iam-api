package com.mnd.iam.domain.mfa.dto;

import java.util.Map;

/** A consumed challenge: the purpose, the phone, and the binding the issuer stored (for example action and target). */
public record VerifiedOtpChallenge(String id, OtpPurpose purpose, String phoneE164, Map<String, String> binding) {

  @Override
  public String toString() {
    return "VerifiedOtpChallenge[id=" + id + ", purpose=" + purpose + ", phone=[REDACTED]]";
  }
}
