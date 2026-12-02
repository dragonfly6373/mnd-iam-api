package com.mnd.iam.domain.rbac.dto;

/**
 * What the federated sign-in knows about a person who presents an invitation token (ADR-004 D7, D9): the upstream
 * registration id, the verified subject, the issuer, and the ID token's email claims. Nothing here is ever logged.
 */
public record InviteeSignIn(String provider, String subject, String issuer, String email, boolean emailVerified,
    String givenName, String familyName) {

  @Override
  public String toString() {
    return "InviteeSignIn[provider=" + provider + ", subject=[REDACTED], email=[REDACTED]]";
  }
}
