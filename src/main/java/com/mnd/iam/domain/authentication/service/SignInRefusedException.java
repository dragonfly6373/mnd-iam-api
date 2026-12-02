package com.mnd.iam.domain.authentication.service;

/** The upstream authenticated the person, but this service refuses the sign-in. Carries no subject. */
public final class SignInRefusedException extends RuntimeException {

  /** Why a sign-in was refused; the name is the logged {@code reason}. */
  public enum Reason {
    UNKNOWN_IDENTITY("unknownIdentity"),
    DEACTIVATED("deactivated"),
    INVALID_SUBJECT("invalidSubject"),
    CONFLICT("concurrentProvisioning"),
    /** The invitation presented with the sign-in was refused; {@link #publicCode()} says why (ADR-004 D10). */
    INVITE_REFUSED("inviteRefused");

    private final String logValue;

    Reason(String logValue) {
      this.logValue = logValue;
    }

    public String logValue() {
      return logValue;
    }
  }

  private final Reason reason;
  private final String publicCode;

  public SignInRefusedException(Reason reason) {
    this(reason, null);
  }

  /** {@code publicCode} is the stable {@code invite_*} reason shown on the sign-in page; null for every other refusal. */
  public SignInRefusedException(Reason reason, String publicCode) {
    super("Sign-in refused: " + reason.logValue() + (publicCode == null ? "" : " " + publicCode));
    this.reason = reason;
    this.publicCode = publicCode;
  }

  public String publicCode() {
    return publicCode;
  }

  public Reason reason() {
    return reason;
  }
}
