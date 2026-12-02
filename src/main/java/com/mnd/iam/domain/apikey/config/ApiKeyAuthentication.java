package com.mnd.iam.domain.apikey.config;

import com.mnd.iam.domain.apikey.dto.ApiKeyPrincipal;
import com.mnd.iam.domain.apikey.dto.ApiKeyType;
import java.util.List;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * An authenticated API key. Its authorities say only that it is a key and which type: {@value #SECRET} or
 * {@value #PUBLISHABLE}. No identity role and no permission: a key never acts as a person (store-api SAD §11).
 */
final class ApiKeyAuthentication extends AbstractAuthenticationToken {

  /** Authority of an authenticated secret key (chain 3 admits only this to {@code /keys}). */
  static final String SECRET = "API_KEY_SECRET";
  static final String PUBLISHABLE = "API_KEY_PUBLISHABLE";

  private final transient ApiKeyPrincipal principal;

  ApiKeyAuthentication(ApiKeyPrincipal principal) {
    super(List.of(new SimpleGrantedAuthority("ROLE_API_KEY"),
        new SimpleGrantedAuthority(principal.type() == ApiKeyType.SECRET ? SECRET : PUBLISHABLE)));
    this.principal = principal;
    setAuthenticated(true);
  }

  @Override
  public Object getCredentials() {
    return "";
  }

  @Override
  public Object getPrincipal() {
    return principal;
  }
}
