package com.mnd.iam.domain.authentication.dto;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

/**
 * The principal of a signed-in browser session (E03-T03): only this service's {@code auth_identity}
 * id and the provider's registration id. It deliberately carries nothing from the upstream: no
 * subject, email, name, or token, because the session is stored in PostgreSQL and the upstream
 * token must never be persisted (CONTEXT §1). {@link #getName()} is the identity id, which E03-T05
 * puts into the {@code sub} claim.
 *
 * <p>It implements {@link OidcUser} only because Spring Security's OIDC login requires one; the ID
 * token it returns is a placeholder without a token value.
 */
public final class SignedInIdentity implements OidcUser, Serializable {

  @Serial private static final long serialVersionUID = 1L;

  private final String authIdentityId;
  private final String provider;
  private final Instant signedInAt;

  public SignedInIdentity(String authIdentityId, String provider, Instant signedInAt) {
    this.authIdentityId = authIdentityId;
    this.provider = provider;
    this.signedInAt = signedInAt;
  }

  public String authIdentityId() {
    return authIdentityId;
  }

  /** The registration id of the upstream provider this session signed in with. */
  public String provider() {
    return provider;
  }

  public Instant signedInAt() {
    return signedInAt;
  }

  @Override
  public String getName() {
    return authIdentityId;
  }

  @Override
  public Map<String, Object> getAttributes() {
    return getClaims();
  }

  @Override
  public Map<String, Object> getClaims() {
    return Map.of("sub", authIdentityId);
  }

  @Override
  public Collection<? extends GrantedAuthority> getAuthorities() {
    return List.of(new SimpleGrantedAuthority("ROLE_USER"));
  }

  @Override
  public OidcIdToken getIdToken() {
    return new OidcIdToken("redacted", signedInAt, signedInAt.plusSeconds(1), getClaims());
  }

  @Override
  public OidcUserInfo getUserInfo() {
    return null;
  }

  @Override
  public String toString() {
    return "SignedInIdentity[provider=" + provider + "]";
  }
}
