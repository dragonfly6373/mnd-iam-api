package com.mnd.iam.domain.sso.config;

import com.mnd.iam.domain.sso.dto.RevocationReason;
import com.mnd.iam.domain.sso.service.TokenRevocationContract;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;

/**
 * RP-initiated logout (E03-T07, plan P3): after the library has validated the ID-token hint and the session, the
 * identity's authorizations for the logging-out client are revoked, so its refresh tokens stop working. The HTTP
 * session is ended by the library's logout handler. Other clients' tokens stay valid (their access tokens expire
 * within 5 minutes, their refresh tokens by their own expiry): back-channel logout is not built (P3).
 */
final class LogoutTokenRevocation implements AuthenticationProvider {

  private final AuthenticationProvider delegate;
  private final TokenRevocationContract revocation;

  LogoutTokenRevocation(AuthenticationProvider delegate, TokenRevocationContract revocation) {
    this.delegate = delegate;
    this.revocation = revocation;
  }

  @Override
  public Authentication authenticate(Authentication authentication) throws AuthenticationException {
    Authentication result = delegate.authenticate(authentication);
    if (result instanceof OidcLogoutAuthenticationToken logout && logout.getPrincipal() instanceof Authentication user
        && logout.getClientId() != null) {
      revocation.revokeClientAuthorizations(user.getName(), logout.getClientId(), RevocationReason.LOGOUT);
    }
    return result;
  }

  @Override
  public boolean supports(Class<?> authentication) {
    return delegate.supports(authentication);
  }
}
