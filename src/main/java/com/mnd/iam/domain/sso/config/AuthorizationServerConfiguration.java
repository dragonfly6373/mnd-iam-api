package com.mnd.iam.domain.sso.config;

import static org.springframework.security.config.Customizer.withDefaults;

import com.mnd.iam.domain.sso.repository.DigestingAuthorizationService;
import com.mnd.iam.domain.sso.repository.DigestingRegisteredClientRepository;
import com.mnd.iam.domain.sso.repository.TokenDigester;
import com.mnd.iam.domain.sso.service.ClientPolicy;
import com.mnd.iam.domain.sso.service.IssuerVerifier;
import com.mnd.iam.domain.sso.service.SigningKeySettings;
import com.mnd.iam.domain.sso.service.TokenRevocationContract;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationServerMetadataClaimNames;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.ExceptionTranslationFilter;
import com.mnd.iam.domain.authentication.config.MfaStepGateFilter;
import com.mnd.iam.domain.mfa.service.MfaStatusContract;
import com.mnd.iam.domain.authentication.service.ZaloMiniAppSignInContract;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import com.mnd.iam.domain.mfa.service.TrustedDeviceContract;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;
import org.springframework.security.web.util.matcher.NegatedRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * Security chain 1 of ADR-001 D13: the authorization-server endpoints (E03-T01).
 *
 * <p>Enabled (OD2-A): authorization, token, JWKS, revocation, OAuth2 metadata, OIDC discovery,
 * UserInfo, and RP-initiated logout. Device authorization, pushed authorization requests, and
 * dynamic client registration are opt-in in the module and stay off. Token introspection cannot be
 * switched off in the module, so its keys are removed from both metadata documents. The paths of
 * every disabled endpoint are kept out of this chain, so the last chain denies them.
 *
 * <p>Signing keys come from {@link SigningKeyConfiguration} (E03-T02). A token request that cannot
 * be signed gets {@code 503 temporarily_unavailable} from {@link TokenErrorResponseHandler}. An
 * unauthenticated browser request is sent to the sign-in page of chain 2 (E03-T03).
 */
@Configuration(proxyBeanMethods = false)
public class AuthorizationServerConfiguration {

  /** Metadata keys of the disabled introspection endpoint. */
  static final List<String> REMOVED_METADATA = List.of(
      OAuth2AuthorizationServerMetadataClaimNames.INTROSPECTION_ENDPOINT,
      OAuth2AuthorizationServerMetadataClaimNames.INTROSPECTION_ENDPOINT_AUTH_METHODS_SUPPORTED);

  @Bean
  // Filter chains exist only in a servlet web application; contexts without one keep the stores.
  @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
  @Order(1)
  SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http, AuthorizationServerSettings settings,
      RegisteredClientRepository registeredClients, UserInfoMapper userInfoMapper,
      TokenRevocationContract revocation, MfaStatusContract mfa, TrustedDeviceContract devices,
      ZaloMiniAppSignInContract zaloSignIn, OAuth2AuthorizationService authorizations,
      OAuth2TokenGenerator<? extends OAuth2Token> tokenGenerator) {
    RequestMatcher disabled = disabledEndpoints(settings);
    http.oauth2AuthorizationServer(server -> {
      // A browser preflight (OPTIONS) for a CORS path must reach this chain's CORS filter, not the last chain's 401.
      http.securityMatcher(new AndRequestMatcher(new OrRequestMatcher(server.getEndpointsMatcher(), preflights()),
          new NegatedRequestMatcher(disabled)));
      // The Zalo Mini App exchange replaces the library's own token exchange (ADR-006).
      server.tokenEndpoint(token -> token.errorResponseHandler(new TokenErrorResponseHandler())
          .accessTokenRequestConverters(ZaloTokenExchange::registerConverter)
          .authenticationProviders(providers -> ZaloTokenExchange.registerProvider(providers,
              new ZaloTokenExchange.Provider(zaloSignIn, authorizations, tokenGenerator))));
      // A public client may use its refresh token without a secret (E03-T04).
      server.clientAuthentication(client -> client
          .authenticationConverter(new PublicClientRefresh.Converter(settings.getTokenRevocationEndpoint()))
          .authenticationProviders(providers -> PublicClientRefresh.register(providers, registeredClients)));
      server.authorizationServerMetadataEndpoint(metadata -> metadata.authorizationServerMetadataCustomizer(
          builder -> builder.claims(AuthorizationServerConfiguration::removeDisabledEndpoints)));
      server.oidc(oidc -> oidc.userInfoEndpoint(userInfo -> userInfo.userInfoMapper(userInfoMapper))
          .logoutEndpoint(logout -> logout.authenticationProviders(providers -> providers.replaceAll(
              provider -> new LogoutTokenRevocation(provider, revocation))))
          .providerConfigurationEndpoint(provider -> provider.providerConfigurationCustomizer(
          builder -> builder.claims(AuthorizationServerConfiguration::removeDisabledEndpoints))));
    });
    // A person with an enabled TOTP factor passes the MFA page before a code is issued (E04-T01, ADR-004).
    http.addFilterBefore(new MfaStepGateFilter(mfa, devices, settings.getAuthorizationEndpoint()), ExceptionTranslationFilter.class);
    http.cors(withDefaults());
    http.authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated());
    // UserInfo and logout read this service's own access tokens.
    http.oauth2ResourceServer(resourceServer -> resourceServer.jwt(withDefaults()));
    // A browser is sent to the sign-in page of chain 2 (E03-T03); the saved request is replayed after sign-in.
    // Other callers (an access-token request to UserInfo, for example) get 401.
    http.exceptionHandling(exceptions -> exceptions
        .defaultAuthenticationEntryPointFor(new LoginUrlAuthenticationEntryPoint("/login"), htmlOnly())
        .defaultAuthenticationEntryPointFor(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED), AnyRequestMatcher.INSTANCE));
    return http.build();
  }

  /** {@code OPTIONS} on the paths that serve browser origins ({@link BrowserOriginConfiguration#PATHS}). */
  static RequestMatcher preflights() {
    PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
    return new OrRequestMatcher(BrowserOriginConfiguration.PATHS.stream()
        .map(path -> (RequestMatcher) paths.matcher(org.springframework.http.HttpMethod.OPTIONS, path)).toList());
  }

  /** Only a request that explicitly accepts HTML is a browser; no Accept header, or a wildcard one, is not. */
  static RequestMatcher htmlOnly() {
    MediaTypeRequestMatcher html = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
    html.setIgnoredMediaTypes(java.util.Set.of(MediaType.ALL));
    return html;
  }

  /**
   * Paths of disabled endpoints (OD2-A). The module's client-authentication filter also matches the
   * device-authorization and PAR paths, so all of them are kept out of this chain explicitly.
   */
  static RequestMatcher disabledEndpoints(AuthorizationServerSettings settings) {
    PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
    return new OrRequestMatcher(
        paths.matcher(settings.getTokenIntrospectionEndpoint()),
        paths.matcher(settings.getDeviceAuthorizationEndpoint()),
        paths.matcher(settings.getDeviceVerificationEndpoint()),
        paths.matcher(settings.getPushedAuthorizationRequestEndpoint()),
        paths.matcher(settings.getClientRegistrationEndpoint()),
        paths.matcher(settings.getOidcClientRegistrationEndpoint()));
  }

  static void removeDisabledEndpoints(Map<String, Object> claims) {
    REMOVED_METADATA.forEach(claims::remove);
  }

  /** The fixed issuer (OD5-A); default endpoint paths of the module. */
  @Bean
  AuthorizationServerSettings authorizationServerSettings(@Value("${iam.sso.issuer:}") String issuer,
      Environment environment) {
    String verified = IssuerVerifier.verify(issuer, environment.matchesProfiles("prod"));
    return AuthorizationServerSettings.builder().issuer(verified).build();
  }

  /** Delegating encoder: bcrypt for new digests (OD4-A); the decorator refuses other encodings. */
  @Bean
  PasswordEncoder clientSecretEncoder() {
    return PasswordEncoderFactories.createDelegatingPasswordEncoder();
  }

  @Bean
  RegisteredClientRepository registeredClientRepository(JdbcOperations jdbc, PasswordEncoder clientSecretEncoder,
      SigningKeySettings signingKeys, Environment environment) {
    ClientPolicy policy = new ClientPolicy(ClientPolicy.maxAccessTokenTtl(signingKeys.retiredRetention()),
        environment.matchesProfiles("prod"));
    return new DigestingRegisteredClientRepository(new JdbcRegisteredClientRepository(jdbc), clientSecretEncoder,
        policy);
  }

  @Bean
  TokenDigester tokenDigester(@Value("${iam.sso.token-digest-key:}") String key) {
    return new TokenDigester(key);
  }

  @Bean
  OAuth2AuthorizationService authorizationService(JdbcOperations jdbc, RegisteredClientRepository clients,
      TokenDigester tokenDigester) {
    return new DigestingAuthorizationService(jdbc, clients, tokenDigester);
  }

  @Bean
  OAuth2AuthorizationConsentService authorizationConsentService(JdbcOperations jdbc, RegisteredClientRepository clients) {
    return new JdbcOAuth2AuthorizationConsentService(jdbc, clients);
  }
}
