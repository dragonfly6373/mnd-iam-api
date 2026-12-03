package com.mnd.iam.domain.mfa.dto;

/** Request bodies of the email-verification routes (E04-T03 email part). Strings are checked by the service. */
public final class EmailVerificationBodies {

  private EmailVerificationBodies() {}

  /** {@code POST /auth/email-verification}. */
  public record Request(String email) {
    @Override
    public String toString() {
      return "Request[email=[REDACTED]]";
    }
  }

  /** {@code POST /auth/email-verification/completion}. */
  public record Completion(String verificationId, String code) {
    @Override
    public String toString() {
      return "Completion[verificationId=" + verificationId + ", code=[REDACTED]]";
    }
  }
}
