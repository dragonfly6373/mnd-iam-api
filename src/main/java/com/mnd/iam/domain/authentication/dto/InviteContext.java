package com.mnd.iam.domain.authentication.dto;

/**
 * An invitation presented with a federated sign-in (ADR-004 D6): the raw token from the authorization request and the
 * ID token's email claims. Never logged.
 */
public record InviteContext(String token, String email, boolean emailVerified, String givenName, String familyName) {

  @Override
  public String toString() {
    return "InviteContext[token=[REDACTED], email=[REDACTED]]";
  }
}
