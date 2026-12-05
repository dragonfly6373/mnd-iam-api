package com.mnd.iam.domain.sso.config;

import com.mnd.iam.common.api.ApiError;
import com.mnd.iam.common.api.ApiErrorCode;
import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.sso.service.TokenRevocationContract;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import tools.jackson.databind.json.JsonMapper;

/**
 * Security chain 3 of ADR-001 D13 (E03-T08): the REST API for {@code /iam/**}, {@code /keys/**}, {@code /invites/**},
 * {@code /system/**}, and {@code /auth/**}. Stateless, CSRF off, bearer JWTs issued by this service verified as a
 * resource server ({@link RestApiJwt}). The route matrix is {@code .rules/docs/02-4_SAD_REST_Route_Matrix.md};
 * {@code RestRouteMatrixTest} keeps it equal to this configuration and to the controllers.
 *
 * <p>Route rules here only separate persons from machines and check the one scope a machine route needs. Permission
 * checks (store and platform codes, escalation guards, step-up) stay in the owning services, which take the caller's
 * identity id, as in the source system. A request with no credential is {@code 401}; a credential without the
 * authority is {@code 403}; a path of these prefixes that has no rule is denied. API keys (E05-T01) join through a
 * {@link RestApiChainCustomizer}.
 */
@Configuration(proxyBeanMethods = false)
public class RestApiSecurityConfiguration {

  /** The path prefixes of chain 3. */
  static final List<String> PREFIXES = List.of("/iam/**", "/keys/**", "/invites/**", "/system/**", "/auth/**");

  /** The scope of the store-api machine client (ADR-003 D5). */
  static final String STORE_DIRECTORY_SCOPE = "SCOPE_iam.store_directory.write";
  static final String STEP_UP_CONSUME_SCOPE = "SCOPE_iam.step_up.consume";
  static final String PHONE_VERIFICATION_READ_SCOPE = "SCOPE_iam.phone_verification.read";
  static final String ZALO_LOCATION_SCOPE = "SCOPE_iam.zalo_location.resolve";
  static final String API_KEY_INTROSPECT_SCOPE = "SCOPE_iam.api_keys.introspect";

  private static final Logger log = LoggerFactory.getLogger(RestApiSecurityConfiguration.class);

  @Bean
  @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
  @Order(3)
  SecurityFilterChain restApiSecurityFilterChain(HttpSecurity http, JWKSource<SecurityContext> keys,
      AuthorizationServerSettings settings, TokenRevocationContract revocation, JsonMapper json,
      ObjectProvider<RestApiChainCustomizer> customizers) throws Exception {
    PathPatternRequestMatcher.Builder paths = PathPatternRequestMatcher.withDefaults();
    http.securityMatcher(new OrRequestMatcher(PREFIXES.stream().map(paths::matcher).toArray(RequestMatcher[]::new)));
    http.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .csrf(AbstractHttpConfigurer::disable)
        .formLogin(AbstractHttpConfigurer::disable)
        .httpBasic(AbstractHttpConfigurer::disable)
        .logout(AbstractHttpConfigurer::disable)
        .requestCache(AbstractHttpConfigurer::disable)
        .cors(Customizer.withDefaults());
    http.authorizeHttpRequests(authorize -> authorize
        .requestMatchers(HttpMethod.GET, "/iam/me", "/system/iam/me").hasAuthority(RestApiJwt.PERSON)
        .requestMatchers(HttpMethod.POST, "/invites").hasAuthority(RestApiJwt.PERSON)
        .requestMatchers("/iam/stores/*/roles", "/iam/stores/*/roles/**").hasAuthority(RestApiJwt.PERSON)
        .requestMatchers("/iam/stores/*/api-keys", "/iam/stores/*/api-keys/**").hasAuthority(RestApiJwt.PERSON)
        .requestMatchers("/system/iam/platform-roles", "/system/iam/platform-roles/**", "/system/iam/platform-permissions")
            .hasAuthority(RestApiJwt.PERSON)
        .requestMatchers(HttpMethod.POST, "/auth/mfa/enrollment", "/auth/mfa/enrollment/confirmation",
            "/auth/mfa/recovery-codes/rotation").hasAuthority(RestApiJwt.PERSON)
        .requestMatchers(HttpMethod.POST, "/auth/step-up", "/auth/step-up/completion", "/auth/step-up/totp")
            .hasAuthority(RestApiJwt.PERSON)
        .requestMatchers(HttpMethod.POST, "/system/step-up/consume")
            .access(org.springframework.security.authorization.AuthorizationManagers.allOf(
                org.springframework.security.authorization.AuthorityAuthorizationManager.hasAuthority(RestApiJwt.MACHINE),
                org.springframework.security.authorization.AuthorityAuthorizationManager.hasAuthority(STEP_UP_CONSUME_SCOPE)))
        // An authenticated secret API key (E05-T01, apikey.config.ApiKeyAuthentication.SECRET); anything else is 403.
        .requestMatchers(HttpMethod.POST, "/keys").hasAuthority("API_KEY_SECRET")
        .requestMatchers(HttpMethod.GET, "/keys").hasAuthority("API_KEY_SECRET")
        .requestMatchers(HttpMethod.DELETE, "/keys/*").hasAuthority("API_KEY_SECRET")
        .requestMatchers(HttpMethod.GET, "/auth/devices").hasAuthority(RestApiJwt.PERSON)
        .requestMatchers(HttpMethod.DELETE, "/auth/devices/*").hasAuthority(RestApiJwt.PERSON)
        .requestMatchers(HttpMethod.POST, "/auth/phone-verification", "/auth/phone-verification/completion")
            .hasAuthority(RestApiJwt.PERSON)
        .requestMatchers(HttpMethod.POST, "/auth/identity-link", "/auth/identity-link/completion")
            .hasAuthority(RestApiJwt.PERSON)
        .requestMatchers(HttpMethod.POST, "/auth/email-verification", "/auth/email-verification/completion")
            .hasAuthority(RestApiJwt.PERSON)
        // Operator routes: a person token here; platform.iam.clients.manage / platform.iam.mfa.reset and the
        // PLATFORM_ROLE_CHANGE step-up proof are enforced in MachineClientAdministrationService and MfaResetService.
        .requestMatchers(HttpMethod.POST, "/system/iam/clients/service", "/system/iam/clients/pos",
            "/system/iam/clients/mini-app", "/system/iam/clients/*/secret").hasAuthority(RestApiJwt.PERSON)
        .requestMatchers(HttpMethod.POST, "/system/iam/identities/*/mfa-reset").hasAuthority(RestApiJwt.PERSON)
        .requestMatchers(HttpMethod.POST, "/system/api-keys/introspection")
            .access(org.springframework.security.authorization.AuthorizationManagers.allOf(
                org.springframework.security.authorization.AuthorityAuthorizationManager.hasAuthority(RestApiJwt.MACHINE),
                org.springframework.security.authorization.AuthorityAuthorizationManager.hasAuthority(API_KEY_INTROSPECT_SCOPE)))
        .requestMatchers(HttpMethod.GET, "/system/api-keys/*/active-publishable")
            .access(org.springframework.security.authorization.AuthorizationManagers.allOf(
                org.springframework.security.authorization.AuthorityAuthorizationManager.hasAuthority(RestApiJwt.MACHINE),
                org.springframework.security.authorization.AuthorityAuthorizationManager.hasAuthority(API_KEY_INTROSPECT_SCOPE)))
        .requestMatchers(HttpMethod.POST, "/system/phone-verification/lookup")
            .access(org.springframework.security.authorization.AuthorizationManagers.allOf(
                org.springframework.security.authorization.AuthorityAuthorizationManager.hasAuthority(RestApiJwt.MACHINE),
                org.springframework.security.authorization.AuthorityAuthorizationManager.hasAuthority(PHONE_VERIFICATION_READ_SCOPE)))
        .requestMatchers(HttpMethod.POST, "/system/zalo-mini-app/location")
            .access(org.springframework.security.authorization.AuthorizationManagers.allOf(
                org.springframework.security.authorization.AuthorityAuthorizationManager.hasAuthority(RestApiJwt.MACHINE),
                org.springframework.security.authorization.AuthorityAuthorizationManager.hasAuthority(ZALO_LOCATION_SCOPE)))
        .requestMatchers(HttpMethod.PUT, "/system/store-directory/*")
            .access(org.springframework.security.authorization.AuthorizationManagers.allOf(
                org.springframework.security.authorization.AuthorityAuthorizationManager.hasAuthority(RestApiJwt.MACHINE),
                org.springframework.security.authorization.AuthorityAuthorizationManager.hasAuthority(STORE_DIRECTORY_SCOPE)))
        .anyRequest().denyAll());
    http.oauth2ResourceServer(resourceServer -> resourceServer
        // API-key credentials are read by the key filter (E05-T01); the resource server must not see them as bad JWTs.
        .bearerTokenResolver(new ApiKeyAwareBearerTokenResolver())
        .jwt(jwt -> jwt.decoder(RestApiJwt.decoder(keys, settings.getIssuer()))
            .jwtAuthenticationConverter(RestApiJwt.converter(revocation)))
        .authenticationEntryPoint((request, response, exception) -> {
          // A credential that fails is a security event (WARNING); no credential at all is routine.
          boolean presented = request.getHeader(HttpHeaders.AUTHORIZATION) != null;
          if (presented) {
            log.warn("sso.rest.request.unauthenticated status=401 method={} path={} reason=invalidToken",
                request.getMethod(), LogSafe.id(request.getRequestURI()));
          } else {
            log.info("sso.rest.request.unauthenticated status=401 method={} path={} reason=noCredential",
                request.getMethod(), LogSafe.id(request.getRequestURI()));
          }
          response.setHeader(HttpHeaders.WWW_AUTHENTICATE, presented && exception instanceof InvalidBearerTokenException
              ? "Bearer error=\"invalid_token\"" : "Bearer");
          write(response, json, HttpStatus.UNAUTHORIZED, "Authentication required");
        })
        .accessDeniedHandler((request, response, exception) -> {
          log.warn("sso.rest.request.denied status=403 method={} path={} reason=routeAuthority", request.getMethod(),
              LogSafe.id(request.getRequestURI()));
          write(response, json, HttpStatus.FORBIDDEN, "Forbidden");
        }));
    for (RestApiChainCustomizer customizer : customizers.orderedStream().toList()) {
      customizer.customize(http);
    }
    return http.build();
  }

  private static void write(HttpServletResponse response, JsonMapper json, HttpStatus status, String message)
      throws IOException {
    response.setStatus(status.value());
    response.setContentType(MediaType.APPLICATION_JSON_VALUE);
    response.getWriter().write(json.writeValueAsString(
        ApiResponse.failure(List.of(new ApiError(status == HttpStatus.FORBIDDEN ? ApiErrorCode.FORBIDDEN : ApiErrorCode.UNAUTHORIZED, message)))));
  }

  /** The default bearer-token resolver, except that it leaves {@code pk_} and {@code sk_} credentials to the API-key filter. */
  private static final class ApiKeyAwareBearerTokenResolver
      implements org.springframework.security.oauth2.server.resource.web.BearerTokenResolver {

    private final org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver delegate =
        new org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver();

    @Override
    public String resolve(jakarta.servlet.http.HttpServletRequest request) {
      String token = delegate.resolve(request);
      return token != null && (token.startsWith("pk_") || token.startsWith("sk_")) ? null : token;
    }
  }
}
