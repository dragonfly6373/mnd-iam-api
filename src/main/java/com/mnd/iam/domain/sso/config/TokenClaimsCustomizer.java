package com.mnd.iam.domain.sso.config;

import com.mnd.iam.domain.sso.service.InvalidActiveStoreException;
import com.mnd.iam.domain.sso.service.MachineClientContract;
import com.mnd.iam.domain.sso.service.TokenClaimsContract;
import java.util.Map;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

/**
 * Adds the claims of contract version 1 (E03-T05) to the access token of a signed-in person. The active store
 * comes from the {@code store_id} parameter of the authorization request, or, on a refresh, of the refresh request
 * (the store switch, which re-issues the token). A refresh without the parameter returns to the authorization
 * request's store. Machine grants and ID tokens are left to their own tasks (E03-T06).
 */
@Component
class TokenClaimsCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

  private final TokenClaimsContract claims;

  TokenClaimsCustomizer(TokenClaimsContract claims) {
    this.claims = claims;
  }

  @Override
  public void customize(JwtEncodingContext context) {
    if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
      return;
    }
    AuthorizationGrantType grant = context.getAuthorizationGrantType();
    if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(grant)) {
      machineClaims(context);
      return;
    }
    boolean person = AuthorizationGrantType.AUTHORIZATION_CODE.equals(grant)
        || AuthorizationGrantType.REFRESH_TOKEN.equals(grant);
    if (!person) {
      return;
    }
    try {
      Map<String, Object> custom = claims.accessTokenClaims(context.getPrincipal().getName(), requestedStore(context, grant));
      context.getClaims().claims(target -> target.putAll(custom));
    } catch (InvalidActiveStoreException invalid) {
      throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, invalid.getMessage(), null));
    }
  }

  /**
   * A machine client's kind and store binding come from its registration, never from the request: a POS token names
   * its one store and carries no user permissions; the resource server decides what a terminal may do there.
   */
  private static void machineClaims(JwtEncodingContext context) {
    var settings = context.getRegisteredClient().getClientSettings();
    String kind = settings.getSetting(MachineClientContract.KIND_SETTING);
    if (kind == null) {
      return;
    }
    String store = settings.getSetting(MachineClientContract.STORE_SETTING);
    context.getClaims().claims(target -> {
      target.put("claims_version", TokenClaimsContract.CLAIMS_VERSION);
      target.put("client_kind", kind);
      if (store != null) {
        target.put("store_id", store);
      }
    });
  }

  private static String requestedStore(JwtEncodingContext context, AuthorizationGrantType grant) {
    if (AuthorizationGrantType.REFRESH_TOKEN.equals(grant)
        && context.getAuthorizationGrant() instanceof OAuth2AuthorizationGrantAuthenticationToken request) {
      String onRefresh = asString(request.getAdditionalParameters().get(TokenClaimsContract.STORE_PARAMETER));
      if (onRefresh != null) {
        return onRefresh;
      }
    }
    OAuth2AuthorizationRequest original = context.getAuthorization() == null ? null
        : context.getAuthorization().getAttribute(OAuth2AuthorizationRequest.class.getName());
    return original == null ? null : asString(original.getAdditionalParameters().get(TokenClaimsContract.STORE_PARAMETER));
  }

  /** A repeated or non-text parameter is malformed, not ignored. */
  private static String asString(Object value) {
    if (value == null) {
      return null;
    }
    if (value instanceof String text) {
      return text;
    }
    throw new InvalidActiveStoreException("store_id: must be a single value");
  }
}
