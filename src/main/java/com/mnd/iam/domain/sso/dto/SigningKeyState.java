package com.mnd.iam.domain.sso.dto;

import java.util.Arrays;

/** Lifecycle state of a token signing key (E03-T02 OD2-A); stored lower-case in {@code signing_key.state}. */
public enum SigningKeyState {
  /** Published in JWKS ahead of activation; never signs. At most one. */
  NEXT("next"),
  /** The only key that signs. Exactly one when issuance works. */
  ACTIVE("active"),
  /** Published until its {@code expiresAt}, so tokens it signed keep verifying. */
  RETIRED("retired"),
  /** No longer published; private key deleted. */
  EXPIRED("expired"),
  /** Withdrawn by an operator; no longer published; private key deleted. */
  REVOKED("revoked");

  private final String code;

  SigningKeyState(String code) {
    this.code = code;
  }

  public String code() {
    return code;
  }

  /** Whether JWKS publishes keys in this state (retired keys only until they expire). */
  public boolean published() {
    return this == NEXT || this == ACTIVE || this == RETIRED;
  }

  public static SigningKeyState fromCode(String code) {
    return Arrays.stream(values()).filter(state -> state.code.equals(code)).findFirst()
        .orElseThrow(() -> new IllegalArgumentException("unknown signing key state"));
  }
}
