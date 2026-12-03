package com.mnd.iam.domain.sso.config;

import com.mnd.iam.common.logging.LogSafe;
import jakarta.servlet.http.HttpServletRequest;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.authentication.AuthenticationConverter;

/**
 * The refresh grant for public clients (E03-T04). The library authenticates a public client only
 * through a PKCE code exchange, so a browser or mobile app could never use its refresh token. This
 * accepts {@code grant_type=refresh_token} with a {@code client_id} and no secret from a registered
 * client that has authentication method {@code none} and the {@code refresh_token} grant.
 *
 * <p>What protects the request instead of a secret: the refresh token itself (single use,
 * rotated, bound to this client by the library's refresh provider, digest-only at rest) and reuse
 * detection that revokes the whole authorization ({@code DigestingAuthorizationService}). The policy
 * ({@code ClientPolicy}) makes every refresh-capable client rotate, which is OAuth 2.1 §4.3.1's
 * condition for refresh tokens of public clients.
 */
final class PublicClientRefresh {

  private static final Logger log = LoggerFactory.getLogger(PublicClientRefresh.class);

  private PublicClientRefresh() {}

  /** Converts a secret-less refresh request into an unauthenticated public-client token. */
  static final class Converter implements AuthenticationConverter {

    private final String revocationPath;

    Converter(String revocationPath) {
      this.revocationPath = revocationPath;
    }


    @Override
    public Authentication convert(HttpServletRequest request) {
      // A refresh request at the token endpoint, or a revocation request (RFC 7009 §2.1: a public client is
      // identified by its client_id alone).
      boolean refresh = AuthorizationGrantType.REFRESH_TOKEN.getValue()
          .equals(request.getParameter(OAuth2ParameterNames.GRANT_TYPE));
      // The Zalo Mini App token exchange (ADR-006): its client is public too.
      boolean exchange = AuthorizationGrantType.TOKEN_EXCHANGE.getValue()
          .equals(request.getParameter(OAuth2ParameterNames.GRANT_TYPE));
      boolean revocation = revocationPath.equals(request.getRequestURI())
          && request.getParameter(OAuth2ParameterNames.TOKEN) != null;
      if (!"POST".equals(request.getMethod()) || !(refresh || revocation || exchange)
          || request.getHeader(HttpHeaders.AUTHORIZATION) != null
          || request.getParameter(OAuth2ParameterNames.CLIENT_SECRET) != null) {
        return null; // not ours: a confidential client authenticates the usual way
      }
      String[] clientIds = request.getParameterValues(OAuth2ParameterNames.CLIENT_ID);
      if (clientIds == null || clientIds.length != 1 || clientIds[0].isBlank()) {
        return null;
      }
      Map<String, Object> additional = new HashMap<>();
      request.getParameterMap().forEach((name, values) -> {
        if (!OAuth2ParameterNames.CLIENT_ID.equals(name) && values.length > 0) {
          additional.put(name, values[0]);
        }
      });
      return new OAuth2ClientAuthenticationToken(clientIds[0], ClientAuthenticationMethod.NONE, null, additional);
    }
  }

  /** Authenticates it for a registered public client with the refresh grant. */
  static final class Provider implements AuthenticationProvider {

    private final RegisteredClientRepository clients;

    Provider(RegisteredClientRepository clients) {
      this.clients = clients;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
      OAuth2ClientAuthenticationToken token = (OAuth2ClientAuthenticationToken) authentication;
      RegisteredClient client = clients.findByClientId(token.getPrincipal().toString());
      boolean refresh = AuthorizationGrantType.REFRESH_TOKEN.getValue()
          .equals(token.getAdditionalParameters().get(OAuth2ParameterNames.GRANT_TYPE));
      boolean exchange = AuthorizationGrantType.TOKEN_EXCHANGE.getValue()
          .equals(token.getAdditionalParameters().get(OAuth2ParameterNames.GRANT_TYPE));
      if (client == null || !client.getClientAuthenticationMethods().contains(ClientAuthenticationMethod.NONE)
          || (refresh && !client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.REFRESH_TOKEN))
          || (exchange && !client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.TOKEN_EXCHANGE))) {
        log.warn("sso.client.public_refresh.rejected clientId={} reason=notAPublicRefreshClient",
            LogSafe.id(token.getPrincipal().toString()));
        throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT));
      }
      log.debug("sso.client.public_refresh.authenticated clientId={}", LogSafe.id(client.getClientId()));
      return new OAuth2ClientAuthenticationToken(client, ClientAuthenticationMethod.NONE, null);
    }

    @Override
    public boolean supports(Class<?> authentication) {
      return OAuth2ClientAuthenticationToken.class.isAssignableFrom(authentication);
    }
  }

  /** Whether a token is a secret-less refresh request, which the library's own provider cannot handle. */
  static boolean isPublicRefresh(OAuth2ClientAuthenticationToken token) {
    return ClientAuthenticationMethod.NONE.equals(token.getClientAuthenticationMethod())
        && token.getCredentials() == null
        && token.getAdditionalParameters() != null
        && (AuthorizationGrantType.REFRESH_TOKEN.getValue().equals(
            token.getAdditionalParameters().get(OAuth2ParameterNames.GRANT_TYPE))
            || AuthorizationGrantType.TOKEN_EXCHANGE.getValue().equals(
                token.getAdditionalParameters().get(OAuth2ParameterNames.GRANT_TYPE))
            || token.getAdditionalParameters().containsKey(OAuth2ParameterNames.TOKEN));
  }

  /** The provider list position: before the library's PKCE-only provider. */
  static void register(List<AuthenticationProvider> providers, RegisteredClientRepository clients) {
    providers.addFirst(new Selective(new Provider(clients)));
  }

  /** Delegates only for a secret-less refresh request, so every other client request is untouched. */
  private record Selective(Provider delegate) implements AuthenticationProvider {

    @Override
    public Authentication authenticate(Authentication authentication) {
      return isPublicRefresh((OAuth2ClientAuthenticationToken) authentication) ? delegate.authenticate(authentication) : null;
    }

    @Override
    public boolean supports(Class<?> authentication) {
      return delegate.supports(authentication);
    }
  }
}
