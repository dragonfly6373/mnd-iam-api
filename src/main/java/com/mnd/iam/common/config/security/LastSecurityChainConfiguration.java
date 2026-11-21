package com.mnd.iam.common.config.security;

import com.mnd.iam.common.api.ApiError;
import com.mnd.iam.common.api.ApiErrorCode;
import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.common.logging.LogSafe;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import tools.jackson.databind.json.JsonMapper;

/**
 * The last security chain (E03-T01 OD3-A): every request that no earlier chain matched. Health
 * probes and the error dispatch are public; everything else is denied, {@code 401} with the API
 * envelope. Stateless: no session, no CSRF token, no form login, no HTTP Basic.
 *
 * <p>Chain 1 (authorization server, E03-T01) comes first; chains 2 (sign-in pages, E03-T03) and 3
 * (REST API, E03-T08) take their paths when they land. This chain stays as the deny-by-default
 * catch-all.
 *
 * <p>The {@code 401} uses {@code VALIDATION_ERROR}, as store-api does for its other client errors;
 * distinct codes for {@code 401} and {@code 403} are E06-T02's decision.
 */
@Configuration(proxyBeanMethods = false)
public class LastSecurityChainConfiguration {

  private static final Logger log = LoggerFactory.getLogger(LastSecurityChainConfiguration.class);

  @Bean
  // Filter chains exist only in a servlet web application; contexts without one keep the stores.
  @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
  @Order(Ordered.LOWEST_PRECEDENCE)
  SecurityFilterChain lastSecurityFilterChain(HttpSecurity http, JsonMapper json) {
    http.authorizeHttpRequests(authorize -> authorize
            .requestMatchers("/health", "/health/**", "/error").permitAll()
            .anyRequest().denyAll())
        .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .csrf(AbstractHttpConfigurer::disable)
        .formLogin(AbstractHttpConfigurer::disable)
        .httpBasic(AbstractHttpConfigurer::disable)
        .logout(AbstractHttpConfigurer::disable)
        .requestCache(AbstractHttpConfigurer::disable)
        .exceptionHandling(exceptions -> exceptions
            .authenticationEntryPoint((request, response, exception) -> {
              log.info("security.request.rejected status=401 method={} path={} reason=noMatchingChain",
                  request.getMethod(), LogSafe.id(request.getRequestURI()));
              write(response, json, HttpStatus.UNAUTHORIZED, "Authentication required");
            })
            .accessDeniedHandler((request, response, exception) -> {
              log.info("security.request.rejected status=403 method={} path={} reason=noMatchingChain",
                  request.getMethod(), LogSafe.id(request.getRequestURI()));
              write(response, json, HttpStatus.FORBIDDEN, "Forbidden");
            }));
    return http.build();
  }

  private static void write(HttpServletResponse response, JsonMapper json, HttpStatus status, String message)
      throws IOException {
    response.setStatus(status.value());
    response.setContentType(MediaType.APPLICATION_JSON_VALUE);
    ApiResponse<Void> body = ApiResponse.failure(List.of(new ApiError(ApiErrorCode.VALIDATION_ERROR, message)));
    response.getWriter().write(json.writeValueAsString(body));
  }
}
