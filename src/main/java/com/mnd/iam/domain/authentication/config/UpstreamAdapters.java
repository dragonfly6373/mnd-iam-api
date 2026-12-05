package com.mnd.iam.domain.authentication.config;

import java.time.Clock;
import java.util.Optional;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.Map;

/**
 * The Apple (E03-T12) and Zalo web (E03-T13) upstream adapters behind Spring Security's client machinery: their
 * registrations, the token-endpoint client, the authorization-request shape, and the Zalo user lookup. Anything that is
 * neither registration id goes to Spring's own implementations unchanged.
 */
final class UpstreamAdapters {

  static final String PATH = "/oauth2/authorization";
  static final String REDIRECT = "{baseUrl}/login/oauth2/code/{registrationId}";

  private final AppleClientSecret appleSecret;
  private final ZaloWebClient zalo;
  private final UpstreamAdapterSettings settings;

  UpstreamAdapters(UpstreamAdapterSettings settings, ZaloWebClient zalo, Clock clock) {
    this.settings = settings;
    this.appleSecret = settings.appleConfigured()
        ? new AppleClientSecret(settings.apple().teamId(), settings.apple().keyId(), settings.apple().clientId(),
            settings.apple().privateKey(), clock)
        : null;
    this.zalo = settings.zaloConfigured() ? zalo : null;
  }

  /** Registrations of the configured adapters (empty when none). The Apple key is parsed and used once here, so a bad key stops startup. */
  List<ClientRegistration> registrations() {
    java.util.ArrayList<ClientRegistration> all = new java.util.ArrayList<>();
    if (appleSecret != null) {
      UpstreamAdapterSettings.Apple apple = settings.apple();
      String base = apple.baseUrl().endsWith("/") ? apple.baseUrl().substring(0, apple.baseUrl().length() - 1) : apple.baseUrl();
      // Only the "openid" scope: Apple demands response_mode=form_post for "name" or "email", and the subject suffices.
      all.add(ClientRegistration.withRegistrationId(UpstreamAdapterSettings.APPLE).clientName("Apple")
          .clientId(apple.clientId()).clientSecret(appleSecret.mint())
          .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
          .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri(REDIRECT).scope("openid")
          .authorizationUri(base + "/auth/authorize").tokenUri(base + "/auth/token").jwkSetUri(base + "/auth/keys")
          .issuerUri(base).userNameAttributeName("sub").build());
    }
    if (zalo != null) {
      UpstreamAdapterSettings.ZaloWeb web = settings.zaloWeb();
      String oauth = web.oauthBaseUrl().endsWith("/") ? web.oauthBaseUrl().substring(0, web.oauthBaseUrl().length() - 1) : web.oauthBaseUrl();
      String graph = web.graphBaseUrl().endsWith("/") ? web.graphBaseUrl().substring(0, web.graphBaseUrl().length() - 1) : web.graphBaseUrl();
      all.add(ClientRegistration.withRegistrationId(UpstreamAdapterSettings.ZALO).clientName("Zalo")
          .clientId(web.appId()).clientSecret(web.secretKey())
          .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
          .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri(REDIRECT)
          .authorizationUri(oauth + "/v4/permission").tokenUri(oauth + "/v4/access_token")
          .userInfoUri(graph + "/v2.0/me?fields=id").userNameAttributeName("id").build());
    }
    return all;
  }

  /** Apple: a fresh client-secret JWT per request. Zalo: its own exchange. Others: Spring's client. */
  OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> tokenClient() {
    OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> standard =
        new RestClientAuthorizationCodeTokenResponseClient();
    return request -> {
      String id = request.getClientRegistration().getRegistrationId();
      if (appleSecret != null && UpstreamAdapterSettings.APPLE.equals(id)) {
        ClientRegistration fresh = ClientRegistration.withClientRegistration(request.getClientRegistration())
            .clientSecret(appleSecret.mint()).build();
        return standard.getTokenResponse(new OAuth2AuthorizationCodeGrantRequest(fresh, request.getAuthorizationExchange()));
      }
      if (zalo != null && UpstreamAdapterSettings.ZALO.equals(id)) {
        OAuth2AuthorizationRequest authorization = request.getAuthorizationExchange().getAuthorizationRequest();
        String verifier = authorization.getAttribute(PkceParameterNames.CODE_VERIFIER);
        String token = zalo.exchange(request.getAuthorizationExchange().getAuthorizationResponse().getCode(), verifier);
        return OAuth2AccessTokenResponse.withToken(token)
            .tokenType(org.springframework.security.oauth2.core.OAuth2AccessToken.TokenType.BEARER).expiresIn(3600).build();
      }
      return standard.getTokenResponse(request);
    };
  }

  /** Zalo's authorization request: {@code app_id} instead of {@code client_id}, PKCE, nothing else Zalo does not know. */
  OAuth2AuthorizationRequestResolver authorizationResolver(ClientRegistrationRepository registrations) {
    DefaultOAuth2AuthorizationRequestResolver standard = new DefaultOAuth2AuthorizationRequestResolver(registrations, PATH);
    DefaultOAuth2AuthorizationRequestResolver pkce = new DefaultOAuth2AuthorizationRequestResolver(registrations, PATH);
    pkce.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
    return new OAuth2AuthorizationRequestResolver() {
      @Override
      public OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
        String uri = request.getRequestURI().substring(request.getContextPath().length());
        if (!uri.startsWith(PATH + "/") || uri.indexOf('/', PATH.length() + 1) >= 0) {
          return null; // not the start of an upstream sign-in
        }
        // The one-argument form of Spring's resolver expands {action} in a default redirect URI to "login"; the
        // two-argument form expands it to "authorize", which the sign-in filter does not serve (rehearsal 4.1).
        // So the start of a sign-in always goes through the one-argument form.
        return start(request, uri.substring(PATH.length() + 1));
      }

      @Override
      public OAuth2AuthorizationRequest resolve(HttpServletRequest request, String registrationId) {
        return start(request, registrationId);
      }

      private OAuth2AuthorizationRequest start(HttpServletRequest request, String registrationId) {
        boolean zaloStart = zalo != null && UpstreamAdapterSettings.ZALO.equals(registrationId);
        if (!zaloStart) {
          return standard.resolve(request);
        }
        OAuth2AuthorizationRequest base = pkce.resolve(request);
        if (base == null) {
          return null;
        }
        return OAuth2AuthorizationRequest.from(base).authorizationRequestUri(uriBuilder -> {
          uriBuilder.replaceQueryParam("client_id").replaceQueryParam("response_type").replaceQueryParam("scope");
          return uriBuilder.queryParam("app_id", base.getClientId()).build(Map.of());
        }).build();
      }
    };
  }

  /** Zalo's user lookup (the id), else Spring's. */
  OAuth2UserService<OAuth2UserRequest, OAuth2User> userFetcher() {
    DefaultOAuth2UserService standard = new DefaultOAuth2UserService();
    return request -> {
      if (zalo != null && UpstreamAdapterSettings.ZALO.equals(request.getClientRegistration().getRegistrationId())) {
        String id = zalo.userId(request.getAccessToken().getTokenValue());
        return new DefaultOAuth2User(List.of(), Map.of("id", id), "id");
      }
      return standard.loadUser(request);
    };
  }

  Optional<ZaloWebClient> zaloClient() {
    return Optional.ofNullable(zalo);
  }
}
