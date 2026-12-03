package com.mnd.iam.domain.authentication.config;

import com.mnd.iam.domain.authentication.service.SignInProviders;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Security chain 2 of ADR-001 D13 (E03-T03): the browser sign-in pages. Session cookie (stored in
 * PostgreSQL, D14) and CSRF protection are on; there are no form posts, only the sign-in page and
 * the upstream redirect and callback. Paths: {@code /login}, {@code /oauth2/authorization/*} (start
 * of an upstream sign-in), and {@code /login/oauth2/code/*} (the upstream callback).
 *
 * <p>Chain 1 sends an unauthenticated authorization request to {@code /login} and the saved request
 * is replayed after sign-in. Federated login is enabled only when a provider is configured
 * ({@code spring.security.oauth2.client.registration.*}); without one the page says so and nobody can
 * sign in. No local password, no form login, no remember-me (OD10).
 */
@Configuration(proxyBeanMethods = false)
public class SignInSecurityConfiguration {

  /** The sign-in page path, shared with chain 1's entry point. */
  public static final String LOGIN_PAGE = "/login";

  @Bean
  // Filter chains exist only in a servlet web application; contexts without one keep the services.
  @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
  @Order(2)
  SecurityFilterChain signInSecurityFilterChain(HttpSecurity http,
      ObjectProvider<ClientRegistrationRepository> registrations,
      OAuth2UserService<OidcUserRequest, OidcUser> oidcUserService,
      OAuth2UserService<OAuth2UserRequest, OAuth2User> oauth2UserService, UpstreamAdapters adapters) throws Exception {
    http.securityMatcher(LOGIN_PAGE, LOGIN_PAGE + "/**", "/oauth2/authorization/**")
        .authorizeHttpRequests(authorize -> authorize
            .requestMatchers(LOGIN_PAGE, "/oauth2/authorization/**", LOGIN_PAGE + "/oauth2/code/**").permitAll()
            .requestMatchers(MfaStepGateFilter.MFA_PAGE, MfaStepGateFilter.MFA_PAGE + "/reset", MfaStepGateFilter.MFA_PAGE + "/reset/send").authenticated()
            .requestMatchers(MfaStepGateFilter.DEVICE_PAGE, MfaStepGateFilter.DEVICE_PAGE + "/send").authenticated()
            .anyRequest().denyAll())
        .formLogin(form -> form.disable())
        .httpBasic(basic -> basic.disable())
        .rememberMe(remember -> remember.disable());
    ClientRegistrationRepository repository = registrations.getIfAvailable();
    if (repository != null) {
      http.oauth2Login(login -> login
          .loginPage(LOGIN_PAGE)
          .defaultSuccessUrl(LOGIN_PAGE)
          .failureHandler(new SignInFailureHandler())
          .authorizedClientRepository(new DiscardingAuthorizedClientRepository())
          .tokenEndpoint(token -> token.accessTokenResponseClient(adapters.tokenClient()))
          .authorizationEndpoint(authorization -> authorization
              .authorizationRequestResolver(adapters.authorizationResolver(repository)))
          .userInfoEndpoint(userInfo -> userInfo.userService(oauth2UserService).oidcUserService(oidcUserService)));
    }
    return http.build();
  }
}
