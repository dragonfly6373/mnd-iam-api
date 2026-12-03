package com.mnd.iam.domain.authentication.service;

/** A Zalo Mini App sign-in that did not complete; the reason is for the caller's error mapping, never a secret. */
public class ZaloSignInException extends RuntimeException {

  /** {@code UNAVAILABLE}: off, no adapter, or Zalo unreachable (retry later); the others are the caller's problem. */
  public enum Reason {
    UNAVAILABLE, INVALID_TOKEN, INVALID_PHONE_TOKEN, IDENTITY_REFUSED, MFA_REQUIRED
  }

  private final Reason reason;

  public ZaloSignInException(Reason reason) {
    super(reason.name());
    this.reason = reason;
  }

  public Reason reason() {
    return reason;
  }
}
