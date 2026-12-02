package com.mnd.iam.domain.rbac.service;

/**
 * An invitation cannot be accepted (ADR-004 D10). The reason is specific because the person already holds the token;
 * it never says whether another subject or email exists. Carries no token, email, or subject.
 */
public final class InviteRefusedException extends RuntimeException {

  /** Why; {@link #code()} is the stable public value ({@code invite_*}). */
  public enum Reason {
    UNKNOWN("invite_unknown"),
    EXPIRED("invite_expired"),
    REVOKED("invite_revoked"),
    ALREADY_USED("invite_already_used"),
    EMAIL_MISMATCH("invite_email_mismatch"),
    EMAIL_UNVERIFIED("invite_email_unverified"),
    ROLES_GONE("invite_roles_gone"),
    IDENTITY_DEACTIVATED("invite_identity_deactivated"),
    CONFLICT("invite_conflict");

    private final String code;

    Reason(String code) {
      this.code = code;
    }

    public String code() {
      return code;
    }
  }

  private final Reason reason;

  public InviteRefusedException(Reason reason) {
    super("Invitation refused: " + reason.code());
    this.reason = reason;
  }

  public Reason reason() {
    return reason;
  }
}
