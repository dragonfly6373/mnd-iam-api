package com.mnd.iam.domain.identity.dto;

/**
 * How an identity came to exist, stored in {@code auth_identity.app_metadata}: {@code via} (for
 * example {@code signin} or {@code invite}), an optional opaque {@code reference} (an invite id),
 * and the upstream {@code issuer}. Never an email, a subject, or a name.
 */
public record IdentityProvenance(String via, String reference, String issuer) {

  public IdentityProvenance {
    if (via == null || via.isBlank()) {
      throw new IllegalArgumentException("provenance 'via' is required");
    }
  }

  public static IdentityProvenance signIn(String issuer) {
    return new IdentityProvenance("signin", null, issuer);
  }

  public static IdentityProvenance invite(String inviteId, String issuer) {
    return new IdentityProvenance("invite", inviteId, issuer);
  }
}
