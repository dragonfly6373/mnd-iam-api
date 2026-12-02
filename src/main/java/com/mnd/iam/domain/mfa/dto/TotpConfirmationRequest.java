package com.mnd.iam.domain.mfa.dto;

/** Body of {@code POST /auth/mfa/enrollment/confirmation}: the pending factor and a current TOTP code. */
public record TotpConfirmationRequest(String factorId, String code) {

  @Override
  public String toString() {
    return "TotpConfirmationRequest[factorId=" + factorId + ", code=[redacted]]";
  }
}
