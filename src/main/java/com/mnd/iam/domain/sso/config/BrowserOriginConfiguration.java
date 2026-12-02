package com.mnd.iam.domain.sso.config;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.common.logging.SeverityMarkers;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

/**
 * CORS for the browser-callable endpoints of chain 1 (E03-T04; parity with store-api ADR-040): the
 * token, revocation, JWKS, UserInfo, and discovery endpoints, for the exact origins in
 * {@code iam.cors.allowed-origins} (comma-separated, empty by default: no cross-origin access). No
 * wildcard, no credentials (cookies are never sent cross-origin to these endpoints). The authorization
 * and logout endpoints are browser navigations and need no CORS.
 *
 * <p>An origin is {@code scheme://host[:port]} with no path, query, or trailing slash; {@code *} is
 * refused at startup ({@code ERROR} per problem, {@code CRITICAL sso.startup.failed}).
 */
@Configuration(proxyBeanMethods = false)
public class BrowserOriginConfiguration {

  private static final Logger log = LoggerFactory.getLogger(BrowserOriginConfiguration.class);

  static final List<String> PATHS = List.of("/oauth2/token", "/oauth2/revoke", "/oauth2/jwks", "/userinfo",
      "/.well-known/**");

  static final List<String> REST_PATHS = List.of("/iam/**", "/keys/**", "/invites/**", "/system/**", "/auth/**");

  @Bean
  CorsConfigurationSource corsConfigurationSource(@Value("${iam.cors.allowed-origins:}") String origins) {
    List<String> allowed = verify(origins);
    CorsConfiguration configuration = new CorsConfiguration();
    configuration.setAllowedOrigins(allowed);
    configuration.setAllowedMethods(List.of(HttpMethod.GET.name(), HttpMethod.POST.name(), HttpMethod.OPTIONS.name()));
    configuration.setAllowedHeaders(List.of("Authorization", "Content-Type", "Accept"));
    configuration.setAllowCredentials(false);
    configuration.setMaxAge(3600L);
    UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
    PATHS.forEach(path -> source.registerCorsConfiguration(path, configuration));
    // Chain 3 (E03-T08): the REST API called by the admin and market apps. Same origins; writes and the step-up header.
    CorsConfiguration rest = new CorsConfiguration();
    rest.setAllowedOrigins(allowed);
    rest.setAllowedMethods(List.of(HttpMethod.GET.name(), HttpMethod.POST.name(), HttpMethod.PUT.name(),
        HttpMethod.DELETE.name(), HttpMethod.OPTIONS.name()));
    rest.setAllowedHeaders(List.of("Authorization", "Content-Type", "Accept", "X-Step-Up-Token"));
    rest.setAllowCredentials(false);
    rest.setMaxAge(3600L);
    REST_PATHS.forEach(path -> source.registerCorsConfiguration(path, rest));
    log.info("sso.cors.configured origins={}", allowed.size());
    return source;
  }

  /** The verified origins; @throws IllegalStateException on any problem. */
  static List<String> verify(String raw) {
    List<String> origins = new ArrayList<>();
    List<String> problems = new ArrayList<>();
    if (raw != null && !raw.isBlank()) {
      for (String candidate : raw.split(",")) {
        String origin = candidate.strip();
        if (origin.isEmpty()) {
          continue;
        }
        String problem = problem(origin);
        if (problem == null) {
          origins.add(origin);
        } else {
          problems.add(problem);
        }
      }
    }
    if (!problems.isEmpty()) {
      problems.forEach(problem -> log.error("sso.startup.problem detail=\"{}\"", problem));
      log.error(SeverityMarkers.CRITICAL,
          "sso.startup.failed problems={} reason=invalidCorsOrigins action=fixAndRestart", problems.size());
      throw new IllegalStateException("CORS origin configuration is invalid: " + String.join("; ", problems));
    }
    return List.copyOf(origins);
  }

  private static String problem(String origin) {
    String shown = LogSafe.id(origin);
    if (origin.contains("*")) {
      return "origin '" + shown + "' must not contain a wildcard (IAM_CORS_ALLOWED_ORIGINS)";
    }
    URI uri;
    try {
      uri = new URI(origin);
    } catch (java.net.URISyntaxException e) {
      return "origin '" + shown + "' is not a valid URI";
    }
    String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
    if (!(scheme.equals("https") || scheme.equals("http")) || uri.getHost() == null) {
      return "origin '" + shown + "' must be an absolute http or https origin";
    }
    if (uri.getRawPath() != null && !uri.getRawPath().isEmpty() || uri.getRawQuery() != null
        || uri.getRawFragment() != null || uri.getRawUserInfo() != null) {
      return "origin '" + shown + "' must be scheme://host[:port] only (no path, query, or trailing slash)";
    }
    return null;
  }
}
