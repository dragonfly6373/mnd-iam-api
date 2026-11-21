package com.mnd.iam.domain.sso.service;

/** No usable active signing key: token issuance is blocked (E03-T02 OD4-A). Carries no key material. */
public class SigningKeyUnavailableException extends RuntimeException {

  private final String reason;

  public SigningKeyUnavailableException(String reason) {
    super("no usable active signing key: " + reason);
    this.reason = reason;
  }

  /** {@code missing}, {@code undecryptable}, or {@code keyEncryptionKeyMismatch}. */
  public String reason() {
    return reason;
  }
}
