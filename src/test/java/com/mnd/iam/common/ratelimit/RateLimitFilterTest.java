package com.mnd.iam.common.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import jakarta.servlet.FilterChain;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import tools.jackson.databind.json.JsonMapper;

/** E06-T03: the filter's decisions without a database (a stub limiter counts in memory). */
class RateLimitFilterTest {

  private static final String LOGGER = RateLimitFilter.class.getName();

  @RegisterExtension final LogCapture logs = new LogCapture();

  private final JsonMapper json = JsonMapper.builder().build();
  private final RateLimitRule token = new RateLimitRule("token", List.of("POST"), List.of("/oauth2/token"), 2,
      Duration.ofMinutes(1), true);
  private final RateLimitRule api = new RateLimitRule("auth-api", List.of("POST"), List.of("/auth/**"), 2,
      Duration.ofMinutes(1), false);

  /** Counts per rule in memory. */
  private static class Counting extends RateLimiter {
    private final AtomicInteger hits = new AtomicInteger();

    Counting() {
      super(null);
    }

    @Override
    public Decision hit(String rule, String subject, int limit, long windowSeconds) {
      int n = hits.incrementAndGet();
      return new Decision(n <= limit, n, 42);
    }
  }

  private MockHttpServletResponse call(RateLimitFilter filter, String method, String path, AtomicInteger reached) throws Exception {
    MockHttpServletRequest request = new MockHttpServletRequest(method, path);
    request.setRemoteAddr("203.0.113.7");
    MockHttpServletResponse response = new MockHttpServletResponse();
    FilterChain chain = (req, res) -> reached.incrementAndGet();
    filter.doFilter(request, response, chain);
    return response;
  }

  @Test
  void aRequestOverTheLimitGets429WithRetryAfterAndTheTokenEndpointAnOAuthErrorBody() throws Exception {
    RateLimitFilter filter = new RateLimitFilter(new Counting(), List.of(token), json);
    AtomicInteger reached = new AtomicInteger();

    assertThat(call(filter, "POST", "/oauth2/token", reached).getStatus()).isEqualTo(200);
    assertThat(call(filter, "POST", "/oauth2/token", reached).getStatus()).isEqualTo(200);
    MockHttpServletResponse limited = call(filter, "POST", "/oauth2/token", reached);
    MockHttpServletResponse again = call(filter, "POST", "/oauth2/token", reached);

    assertThat(reached).hasValue(2);
    assertThat(limited.getStatus()).isEqualTo(429);
    assertThat(limited.getHeader("Retry-After")).isEqualTo("42");
    assertThat(limited.getContentAsString()).contains("\"error\":\"temporarily_unavailable\"");
    assertThat(again.getStatus()).isEqualTo(429);
    // One WARNING for the first rejection, no address in it.
    logs.assertLogged(Severity.WARNING, LOGGER, "ratelimit.exceeded rule=token subject=");
    logs.assertNotContains("203.0.113.7");
  }

  @Test
  void otherRoutesGetTheEnvelopeAndUnlistedRequestsAreNotCounted() throws Exception {
    Counting counting = new Counting();
    RateLimitFilter filter = new RateLimitFilter(counting, List.of(api), json);
    AtomicInteger reached = new AtomicInteger();

    call(filter, "GET", "/auth/devices", reached);
    call(filter, "POST", "/health", reached);
    assertThat(counting.hits).hasValue(0);

    call(filter, "POST", "/auth/step-up", reached);
    call(filter, "POST", "/auth/step-up", reached);
    MockHttpServletResponse limited = call(filter, "POST", "/auth/mfa/enrollment", reached);

    assertThat(limited.getStatus()).isEqualTo(429);
    assertThat(limited.getContentAsString()).contains("\"errors\"").contains("Too many requests");
  }

  @Test
  void aLimiterThatCannotCountLetsTheRequestThroughAndWarns() throws Exception {
    RateLimiter broken = new RateLimiter(null) {
      @Override
      public Decision hit(String rule, String subject, int limit, long windowSeconds) {
        throw new DataAccessResourceFailureException("down");
      }
    };
    RateLimitFilter filter = new RateLimitFilter(broken, List.of(token), json);
    AtomicInteger reached = new AtomicInteger();

    assertThat(call(filter, "POST", "/oauth2/token", reached).getStatus()).isEqualTo(200);

    assertThat(reached).hasValue(1);
    logs.assertLogged(Severity.WARNING, LOGGER, "ratelimit.unavailable rule=token");
  }
}
