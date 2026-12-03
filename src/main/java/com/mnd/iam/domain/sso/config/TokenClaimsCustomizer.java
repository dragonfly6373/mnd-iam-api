package com.mnd.iam.domain.sso.config;

import com.mnd.iam.domain.sso.service.InvalidActiveStoreException;
import com.mnd.iam.domain.sso.service.MachineClientContract;
import com.mnd.iam.domain.sso.service.TokenClaimsContract;
import com.mnd.iam.domain.authentication.dto.SignedInIdentity;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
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
  private final List<String> extraAudiences;

  TokenClaimsCustomizer(TokenClaimsContract claims,
      @Value("${iam.sso.access-token-extra-audiences:}") String extraAudiences) {
    this.claims = claims;
    this.extraAudiences = parseAudiences(extraAudiences);
  }

  /**
   * ADR-008: comma-separated; an empty value means none. A blank entry ('a,,b', ' ') is a configuration mistake and
   * stops startup rather than being dropped silently.
   */
  static List<String> parseAudiences(String raw) {
    if (raw == null || raw.isEmpty()) {
      return List.of();
    }
    List<String> parsed = new ArrayList<>();
    for (String entry : raw.split(",", -1)) {
      String audience = entry.trim();
      if (audience.isEmpty()) {
        throw new IllegalStateException("iam.sso.access-token-extra-audiences (IAM_ACCESS_TOKEN_EXTRA_AUDIENCES) has a blank entry");
      }
      if (!parsed.contains(audience)) {
        parsed.add(audience);
      }
    }
    return List.copyOf(parsed);
  }

  @Override
  public void customize(JwtEncodingContext context) {
    if (OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue())) {
      idTokenClaims(context);
      return;
    }
    if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
      return;
    }
    AuthorizationGrantType grant = context.getAuthorizationGrantType();
    if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(grant)) {
      machineClaims(context);
      return;
    }
    boolean zalo = AuthorizationGrantType.TOKEN_EXCHANGE.equals(grant);
    boolean person = zalo || AuthorizationGrantType.AUTHORIZATION_CODE.equals(grant)
        || AuthorizationGrantType.REFRESH_TOKEN.equals(grant);
    if (!person) {
      return;
    }
    try {
      Map<String, Object> custom = claims.accessTokenClaims(context.getPrincipal().getName(), requestedStore(context, grant),
          SignedInIdentity.hasTotp(context.getPrincipal().getAuthorities()));
      context.getClaims().claims(target -> target.putAll(custom));
      addExtraAudiences(context);
      if (zalo) {
        // ADR-006 D5: the token came from a Zalo exchange, not a federated browser sign-in.
        context.getClaims().claims(target -> target.put("amr",
            new java.util.ArrayList<>(java.util.List.of(ZaloTokenExchange.AMR))));
      }
    } catch (InvalidActiveStoreException invalid) {
      throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, invalid.getMessage(), null));
    }
  }

  /** ADR-008: the client id stays first; each configured audience follows once. Person access tokens only. */
  private void addExtraAudiences(JwtEncodingContext context) {
    if (extraAudiences.isEmpty()) {
      return;
    }
    String clientId = context.getRegisteredClient().getClientId();
    context.getClaims().claims(target -> {
      List<String> audience = new ArrayList<>();
      if (target.get("aud") instanceof java.util.Collection<?> existing) {
        existing.forEach(value -> audience.add(String.valueOf(value)));
      }
      if (!audience.contains(clientId)) {
        audience.add(0, clientId);
      }
      extraAudiences.stream().filter(extra -> !audience.contains(extra)).forEach(audience::add);
      target.put("aud", audience);
    });
  }

  /** The ID token tells the client how the person signed in (ADR-004 D3). */
  private static void idTokenClaims(JwtEncodingContext context) {
    if (!AuthorizationGrantType.AUTHORIZATION_CODE.equals(context.getAuthorizationGrantType())) {
      return;
    }
    boolean mfa = SignedInIdentity.hasTotp(context.getPrincipal().getAuthorities());
    context.getClaims().claims(target -> {
      target.put("amr", new java.util.ArrayList<>(mfa ? java.util.List.of("fed", "otp") : java.util.List.of("fed")));
      target.put("acr", mfa ? TokenClaimsContract.ACR_MFA : TokenClaimsContract.ACR_FEDERATED);
    });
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
