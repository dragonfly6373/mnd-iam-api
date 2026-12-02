package com.mnd.iam.domain.authentication.dto;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;

/**
 * The principal of a signed-in browser session (E03-T03): only this service's {@code auth_identity}
 * id, the provider's registration id, and the sign-in time. It deliberately carries nothing from the
 * upstream: no subject, email, name, or token, because the session is stored in PostgreSQL and the
 * upstream token must never be persisted (CONTEXT §1). {@code getName()} is the identity id, which
 * E03-T05 puts into the {@code sub} claim.
 *
 * <p>It is a plain {@link DefaultOidcUser} on purpose: the authorization server stores the principal
 * of each authorization as JSON, and only the library's own types are on its type allow-list. The ID
 * token inside it is a placeholder without a token value.
 */
public final class SignedInIdentity {

  /** Claim naming the upstream provider's registration id. */
  public static final String PROVIDER_CLAIM = "iam_provider";
  /** Claim with the sign-in time, ISO-8601 (a String: the authorization store allows only a few value types). */
  public static final String AUTH_TIME_CLAIM = "auth_time";

  private SignedInIdentity() {}

  public static OidcUser of(String authIdentityId, String provider, Instant signedInAt) {
    Map<String, Object> claims = Map.of("sub", authIdentityId, PROVIDER_CLAIM, provider,
        AUTH_TIME_CLAIM, signedInAt.toString());
    OidcIdToken placeholder = new OidcIdToken("redacted", signedInAt, signedInAt.plusSeconds(1), claims);
    // The factor with its time is what the library turns into auth_time of the ID token (needed with a session id).
    return new DefaultOidcUser(List.of(new SimpleGrantedAuthority("ROLE_USER"),
        FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY).issuedAt(signedInAt)
            .build()), placeholder, "sub");
  }

  /** Factor authority of a session that passed the TOTP or recovery-code step (ADR-004 D2). */
  public static final String TOTP_AUTHORITY = "FACTOR_TOTP";

  /** The same sign-in after the MFA step: one more factor, issued now. Nothing else changes (the session id stays). */
  public static OidcUser withTotp(OidcUser signedIn, Instant at) {
    List<GrantedAuthority> authorities = new ArrayList<>(signedIn.getAuthorities());
    authorities.add(FactorGrantedAuthority.withAuthority(TOTP_AUTHORITY).issuedAt(at).build());
    return new DefaultOidcUser(authorities, signedIn.getIdToken(), "sub");
  }

  /** Whether the authorities hold the MFA factor. */
  public static boolean hasTotp(java.util.Collection<? extends GrantedAuthority> authorities) {
    return authorities.stream().anyMatch(a -> TOTP_AUTHORITY.equals(a.getAuthority()));
  }

  /** Whether the principal is a sign-in of this service. */
  public static boolean isSignedIn(Object principal) {
    return principal instanceof OAuth2User user && user.getAttributes().containsKey(PROVIDER_CLAIM);
  }

  public static String authIdentityId(OAuth2User user) {
    return user.getName();
  }

  public static String provider(OAuth2User user) {
    return (String) user.getAttributes().get(PROVIDER_CLAIM);
  }

  public static Instant signedInAt(OAuth2User user) {
    return Instant.parse((String) user.getAttributes().get(AUTH_TIME_CLAIM));
  }
}
