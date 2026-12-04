package com.mnd.iam.domain.sso.config;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.authentication.dto.ZaloExchangeResult;
import com.mnd.iam.domain.authentication.service.ZaloMiniAppSignInContract;
import com.mnd.iam.domain.authentication.service.ZaloSignInException;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClaimAccessor;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2TokenExchangeAuthenticationConverter;
import org.springframework.security.web.authentication.AuthenticationConverter;

/**
 * Zalo Mini App sign-in as an RFC 8693 token exchange at {@code /oauth2/token} (ADR-006 D1, D2, D5). The subject token
 * is a Zalo access token; this service verifies it with Zalo (through {@link ZaloMiniAppSignInContract}) and issues its
 * own access token for the resolved identity: no refresh token, the client's access-token lifetime. The library's own
 * exchange of this server's tokens is removed: only the Zalo subject-token type is accepted.
 *
 * <p>Logging: {@code WARNING} for a refusal (the sign-in service logs the detail on {@code audit.authentication.login});
 * the Zalo token and the user id never reach a log line.
 */
final class ZaloTokenExchange {

  static final AuthorizationGrantType GRANT = AuthorizationGrantType.TOKEN_EXCHANGE;
  /** This service's own subject-token type for a Zalo Mini App user access token (RFC 8693 §3). */
  static final String SUBJECT_TOKEN_TYPE = "urn:mnd:iam:token-type:zalo-mini-app-access-token";
  static final String ISSUED_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
  /** The {@code amr} value of a token that came from a Zalo exchange (ADR-006 D5). */
  static final String AMR = "zalo";

  private static final Logger log = LoggerFactory.getLogger(ZaloTokenExchange.class);

  private ZaloTokenExchange() {}

  /** What the converter produced: the Zalo token as an unverified request. {@code toString} hides it. */
  static final class Request extends OAuth2AuthorizationGrantAuthenticationToken {

    private final String subjectToken;
    private final String phoneToken;

    Request(String subjectToken, String phoneToken, Authentication clientPrincipal, Map<String, Object> additionalParameters) {
      super(GRANT, clientPrincipal, additionalParameters);
      this.subjectToken = subjectToken;
      this.phoneToken = phoneToken;
    }

    /** The optional Mini App phone token, or {@code null}. */
    String phoneToken() {
      return phoneToken;
    }

    String subjectToken() {
      return subjectToken;
    }
  }

  static final class Converter implements AuthenticationConverter {

    @Override
    public Authentication convert(HttpServletRequest request) {
      if (!"POST".equals(request.getMethod())
          || !GRANT.getValue().equals(request.getParameter(OAuth2ParameterNames.GRANT_TYPE))) {
        return null;
      }
      String subjectToken = single(request, "subject_token");
      String type = single(request, "subject_token_type");
      if (!SUBJECT_TOKEN_TYPE.equals(type)) {
        throw invalid("subject_token_type: unsupported");
      }
      for (String unsupported : List.of("actor_token", "actor_token_type", "requested_token_type", "resource", "audience")) {
        if (request.getParameter(unsupported) != null) {
          throw invalid(unsupported + ": not supported");
        }
      }
      String[] phones = request.getParameterValues("phone_token");
      if (phones != null && (phones.length != 1 || phones[0].isBlank())) {
        throw invalid("phone_token: exactly one value is required");
      }
      String phoneToken = phones == null ? null : phones[0];
      Authentication client = SecurityContextHolder.getContext().getAuthentication();
      Map<String, Object> additional = new HashMap<>();
      return new Request(subjectToken, phoneToken, client, additional);
    }

    private static String single(HttpServletRequest request, String name) {
      String[] values = request.getParameterValues(name);
      if (values == null || values.length != 1 || values[0].isBlank()) {
        throw invalid(name + ": exactly one value is required");
      }
      return values[0];
    }

    private static OAuth2AuthenticationException invalid(String description) {
      return new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, description, null));
    }
  }

  static final class Provider implements AuthenticationProvider {

    private final ZaloMiniAppSignInContract signIn;
    private final OAuth2AuthorizationService authorizations;
    private final OAuth2TokenGenerator<? extends OAuth2Token> tokenGenerator;

    Provider(ZaloMiniAppSignInContract signIn, OAuth2AuthorizationService authorizations,
        OAuth2TokenGenerator<? extends OAuth2Token> tokenGenerator) {
      this.signIn = signIn;
      this.authorizations = authorizations;
      this.tokenGenerator = tokenGenerator;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
      Request request = (Request) authentication;
      if (!(request.getPrincipal() instanceof OAuth2ClientAuthenticationToken clientPrincipal)
          || !clientPrincipal.isAuthenticated() || clientPrincipal.getRegisteredClient() == null) {
        throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT));
      }
      RegisteredClient client = clientPrincipal.getRegisteredClient();
      if (!client.getAuthorizationGrantTypes().contains(GRANT)) {
        log.warn("sso.token_exchange.rejected clientId={} reason=grantNotAllowed", LogSafe.id(client.getClientId()));
        throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT));
      }
      ZaloExchangeResult exchanged;
      try {
        exchanged = signIn.exchange(request.subjectToken(), request.phoneToken(), client.getClientId());
      } catch (ZaloSignInException e) {
        log.warn("sso.token_exchange.rejected clientId={} reason={}", LogSafe.id(client.getClientId()), e.reason());
        if (e.reason() == ZaloSignInException.Reason.UNAVAILABLE) {
          throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.TEMPORARILY_UNAVAILABLE,
              "Zalo sign-in is not available", null));
        }
        if (e.reason() == ZaloSignInException.Reason.INVALID_PHONE_TOKEN) {
          throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST,
              "phone_token: not accepted", null));
        }
        throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT,
            "The Zalo token was not accepted", null));
      }
      String identityId = exchanged.identityId();
      Authentication principal = UsernamePasswordAuthenticationToken.authenticated(identityId, null, List.of());
      OAuth2TokenContext context = DefaultOAuth2TokenContext.builder()
          .registeredClient(client)
          .principal(principal)
          .authorizationServerContext(AuthorizationServerContextHolder.getContext())
          .authorizedScopes(Set.of())
          .tokenType(OAuth2TokenType.ACCESS_TOKEN)
          .authorizationGrantType(GRANT)
          .authorizationGrant(request)
          .build();
      OAuth2Token generated = tokenGenerator.generate(context);
      if (generated == null) {
        throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.SERVER_ERROR,
            "The token generator failed to generate the access token.", null));
      }
      Instant issuedAt = generated.getIssuedAt();
      OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, generated.getTokenValue(),
          issuedAt, generated.getExpiresAt(), Set.of());
      OAuth2Authorization.Builder authorization = OAuth2Authorization.withRegisteredClient(client)
          .principalName(identityId)
          .authorizationGrantType(GRANT)
          .authorizedScopes(Set.of());
      if (generated instanceof ClaimAccessor claims) {
        authorization.token(accessToken, metadata -> metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME,
            claims.getClaims()));
      } else {
        authorization.accessToken(accessToken);
      }
      authorizations.save(authorization.build());
      log.debug("sso.token_exchange.issued clientId={}", LogSafe.id(client.getClientId()));
      return new OAuth2AccessTokenAuthenticationToken(client, clientPrincipal, accessToken, null,
          answer(exchanged));
    }

    /** {@code accountLinkAvailable} is present only when a phone token was processed (ADR-049 D3). */
    private static Map<String, Object> answer(ZaloExchangeResult exchanged) {
      Map<String, Object> answer = new HashMap<>();
      answer.put("issued_token_type", ISSUED_TOKEN_TYPE);
      if (exchanged.phoneProcessed()) {
        answer.put("accountLinkAvailable", exchanged.accountLinkAvailable());
      }
      return answer;
    }

    @Override
    public boolean supports(Class<?> authentication) {
      return Request.class.isAssignableFrom(authentication);
    }
  }

  /** Replaces the library's exchange (of this server's own tokens) with the Zalo one. */
  static void registerConverter(List<AuthenticationConverter> converters) {
    converters.removeIf(OAuth2TokenExchangeAuthenticationConverter.class::isInstance);
    converters.addFirst(new Converter());
  }

  static void registerProvider(List<AuthenticationProvider> providers, Provider provider) {
    providers.removeIf(OAuth2TokenExchangeAuthenticationProvider.class::isInstance);
    providers.addFirst(provider);
  }
}
