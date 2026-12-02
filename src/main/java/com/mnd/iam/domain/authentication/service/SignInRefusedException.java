package com.mnd.iam.domain.authentication.service;

/** The upstream authenticated the person, but this service refuses the sign-in. Carries no subject. */
public final class SignInRefusedException extends RuntimeException {

  /** Why a sign-in was refused; the name is the logged {@code reason}. */
  public enum Reason {
    UNKNOWN_IDENTITY("unknownIdentity"),
    DEACTIVATED("deactivated"),
    INVALID_SUBJECT("invalidSubject"),
    CONFLICT("concurrentProvisioning");

    private final String logValue;

    Reason(String logValue) {
      this.logValue = logValue;
    }

    public String logValue() {
      return logValue;
    }
  }

  private final Reason reason;

  public SignInRefusedException(Reason reason) {
    super("Sign-in refused: " + reason.logValue());
    this.reason = reason;
  }

  public Reason reason() {
    return reason;
  }
}
