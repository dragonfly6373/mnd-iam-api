package com.mnd.iam.domain.apikey.config;

import com.mnd.iam.domain.apikey.service.ApiKeyContract;
import com.mnd.iam.domain.sso.config.RestApiChainCustomizer;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Plugs API-key authentication into the REST chain (chain 3, E05-T01). An {@code Authorization: Bearer pk_…} or
 * {@code sk_…} credential is validated by {@link ApiKeyContract}; the chain's bearer-token resolver ignores those
 * prefixes (a JWT never starts with them), so the resource server does not reject a key as a bad token. A credential
 * that does not authenticate leaves the request unauthenticated and the chain answers {@code 401} ({@code WARNING}; the
 * service logs the reason). The {@code X-API-Key} header (ADR-053) is E05-T02.
 */
@Configuration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
class ApiKeyChainConfiguration {

  @Bean
  RestApiChainCustomizer apiKeyAuthentication(ApiKeyContract keys) {
    return http -> http.addFilterBefore(new ApiKeyFilter(keys), BearerTokenAuthenticationFilter.class);
  }

  static final class ApiKeyFilter extends OncePerRequestFilter {

    private static final String BEARER = "Bearer ";

    private final ApiKeyContract keys;

    ApiKeyFilter(ApiKeyContract keys) {
      this.keys = keys;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
        throws ServletException, IOException {
      String header = request.getHeader("Authorization");
      if (header != null && header.regionMatches(true, 0, BEARER, 0, BEARER.length())) {
        String credential = header.substring(BEARER.length()).trim();
        if (credential.startsWith("pk_") || credential.startsWith("sk_")) {
          keys.authenticate(credential).ifPresent(principal -> {
            SecurityContext context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(new ApiKeyAuthentication(principal));
            SecurityContextHolder.setContext(context);
          });
        }
      }
      chain.doFilter(request, response);
    }
  }
}
