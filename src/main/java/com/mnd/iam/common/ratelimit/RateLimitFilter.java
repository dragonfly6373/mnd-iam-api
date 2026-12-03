package com.mnd.iam.common.ratelimit;

import com.mnd.iam.common.api.ApiError;
import com.mnd.iam.common.api.ApiErrorCode;
import com.mnd.iam.common.api.ApiResponse;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.json.JsonMapper;

/**
 * Per-address request limits on the abuse-prone endpoints (E06-T03): token and revocation, the federated sign-in start
 * and callback, the MFA and new-device pages, and the {@code /auth/**} writes (step-up, phone verification, MFA).
 * A request over the limit is answered {@code 429} with {@code Retry-After} before any other work. The engines behind
 * the endpoints keep their own limits (OTP sends, TOTP lockout); this is the outer, per-address cap.
 *
 * <p>Logging: the first rejection of a subject in a window is a {@code WARNING} ({@code ratelimit.exceeded}, rule and
 * a digest of the subject, never the address); further rejections in the window are {@code DEBUG}. If the database
 * cannot count, the request is let through ({@code WARNING ratelimit.unavailable}): sign-in is down for everyone
 * then anyway, and a limiter must not be what takes the service down.
 */
public final class RateLimitFilter extends OncePerRequestFilter {

  private static final Logger log = LoggerFactory.getLogger(RateLimitFilter.class);
  private static final AntPathMatcher PATHS = new AntPathMatcher();

  private final RateLimiter limiter;
  private final List<RateLimitRule> rules;
  private final JsonMapper json;

  public RateLimitFilter(RateLimiter limiter, List<RateLimitRule> rules, JsonMapper json) {
    this.limiter = limiter;
    this.rules = rules;
    this.json = json;
  }

  @Override
  protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    String path = request.getRequestURI().substring(request.getContextPath().length());
    for (RateLimitRule rule : rules) {
      if (!rule.matches(request.getMethod(), path, PATHS)) {
        continue;
      }
      RateLimiter.Decision decision;
      try {
        decision = limiter.hit(rule.name(), request.getRemoteAddr(), rule.limit(), rule.window().toSeconds());
      } catch (DataAccessException unavailable) {
        log.warn("ratelimit.unavailable rule={} cause={}", rule.name(), unavailable.getClass().getSimpleName());
        continue;
      }
      if (!decision.allowed()) {
        reject(request, response, rule, decision);
        return;
      }
    }
    chain.doFilter(request, response);
  }

  private void reject(HttpServletRequest request, HttpServletResponse response, RateLimitRule rule,
      RateLimiter.Decision decision) throws IOException {
    if (decision.hits() == rule.limit() + 1) {
      log.warn("ratelimit.exceeded rule={} subject={} limit={} windowSeconds={}", rule.name(),
          RateLimiter.digest(request.getRemoteAddr()), rule.limit(), rule.window().toSeconds());
    } else {
      log.debug("ratelimit.rejected rule={} hits={}", rule.name(), decision.hits());
    }
    response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
    response.setHeader("Retry-After", Long.toString(decision.retryAfterSeconds()));
    response.setHeader("Cache-Control", "no-store");
    response.setContentType(MediaType.APPLICATION_JSON_VALUE);
    Object body = rule.oauthErrorBody()
        ? java.util.Map.of("error", "temporarily_unavailable", "error_description", "Too many requests")
        : ApiResponse.failure(List.of(new ApiError(ApiErrorCode.DOMAIN_CONFLICT, "Too many requests")));
    response.getWriter().write(json.writeValueAsString(body));
  }
}
