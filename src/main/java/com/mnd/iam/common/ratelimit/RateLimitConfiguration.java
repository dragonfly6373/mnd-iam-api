package com.mnd.iam.common.ratelimit;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;

/**
 * The limits (E06-T03). Defaults are per address and per minute; each rule is tuned with
 * {@code iam.rate-limit.<rule>.limit} and {@code iam.rate-limit.<rule>.window}, and {@code iam.rate-limit.enabled=false}
 * turns the filter off (tests that are not about limits do). Behind a proxy the address comes from
 * {@code X-Forwarded-For} only from a trusted proxy (F1, {@code TrustedProxyForwardedHeaderFilter}, {@code IAM_TRUSTED_PROXIES}).
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(name = "iam.rate-limit.enabled", havingValue = "true", matchIfMissing = true)
public class RateLimitConfiguration {

  static List<RateLimitRule> rules(Environment env) {
    return List.of(
        rule(env, "token", List.of("POST"), List.of("/oauth2/token", "/oauth2/revoke"), 120, true),
        rule(env, "sign-in", List.of("GET"), List.of("/oauth2/authorization/*", "/login/oauth2/code/*"), 30, false),
        rule(env, "login-steps", List.of("POST"), List.of("/login/mfa", "/login/mfa/reset", "/login/mfa/reset/send", "/login/device", "/login/device/send"), 30, false),
        rule(env, "auth-api", List.of("POST", "PUT", "DELETE"), List.of("/auth/**"), 30, false));
  }

  private static RateLimitRule rule(Environment env, String name, List<String> methods, List<String> paths, int limit,
      boolean oauthBody) {
    int configuredLimit = env.getProperty("iam.rate-limit." + name + ".limit", Integer.class, limit);
    Duration window = env.getProperty("iam.rate-limit." + name + ".window", Duration.class, Duration.ofMinutes(1));
    if (configuredLimit < 1 || window.toSeconds() < 1) {
      throw new IllegalStateException("iam.rate-limit." + name + ": limit and window must be positive");
    }
    return new RateLimitRule(name, methods, paths, configuredLimit, window, oauthBody);
  }

  @Bean
  RateLimiter rateLimiter(JdbcTemplate jdbc) {
    return new RateLimiter(jdbc);
  }

  @Bean
  RateLimitSweepJob rateLimitSweepJob(RateLimiter limiter) {
    return new RateLimitSweepJob(limiter);
  }

  @Bean
  FilterRegistrationBean<RateLimitFilter> rateLimitFilter(RateLimiter limiter, Environment env, JsonMapper json) {
    FilterRegistrationBean<RateLimitFilter> registration = new FilterRegistrationBean<>(
        new RateLimitFilter(limiter, rules(env), json));
    // Before Spring Security's filter chain (order -100): an over-limit request does no other work.
    registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 50);
    return registration;
  }
}
