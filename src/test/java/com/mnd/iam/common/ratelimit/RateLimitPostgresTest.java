package com.mnd.iam.common.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import javax.sql.DataSource;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** E06-T03: the counters hold under concurrency and across instances sharing one database; the filter limits real HTTP. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
    "iam.rate-limit.enabled=true", "iam.rate-limit.token.limit=3", "iam.rate-limit.token.window=PT1H",
    "iam.rate-limit.auth-api.limit=2", "iam.rate-limit.auth-api.window=PT1H",
    "spring.datasource.hikari.maximum-pool-size=12"})
@Import(PostgresTestConfiguration.class)
class RateLimitPostgresTest {

  @RegisterExtension final LogCapture logs = new LogCapture();

  @LocalServerPort int port;
  @Autowired DataSource dataSource;
  @Autowired JdbcTemplate jdbc;
  @Autowired RateLimitSweepJob sweep;

  @Test
  void twoInstancesSharingTheDatabaseNeverAdmitMoreThanTheLimitUnderConcurrency() throws Exception {
    // Two limiters stand for two service instances: no shared memory, one database.
    RateLimiter first = new RateLimiter(new JdbcTemplate(dataSource));
    RateLimiter second = new RateLimiter(new JdbcTemplate(dataSource));
    String rule = "concurrency-" + UUID.randomUUID();
    ExecutorService pool = Executors.newFixedThreadPool(8);
    try {
      List<Callable<Boolean>> hits = new ArrayList<>();
      for (int i = 0; i < 80; i++) {
        RateLimiter limiter = i % 2 == 0 ? first : second;
        hits.add(() -> limiter.hit(rule, "203.0.113.9", 25, 3600).allowed());
      }
      int allowed = 0;
      for (Future<Boolean> result : pool.invokeAll(hits)) {
        if (result.get()) {
          allowed++;
        }
      }
      assertThat(allowed).isEqualTo(25);
      assertThat(jdbc.queryForObject("SELECT sum(hits) FROM rate_limit_window WHERE rule = ?", Integer.class, rule)).isEqualTo(80);
      // The stored subject is a digest, never the address.
      assertThat(jdbc.queryForObject("SELECT count(*) FROM rate_limit_window WHERE rule = ? AND subject LIKE '%203.0.113%'",
          Integer.class, rule)).isZero();
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  void aDifferentSubjectHasItsOwnCountAndAnOldWindowIsSwept() {
    RateLimiter limiter = new RateLimiter(new JdbcTemplate(dataSource));
    String rule = "subjects-" + UUID.randomUUID();

    assertThat(limiter.hit(rule, "a", 1, 3600).allowed()).isTrue();
    RateLimiter.Decision over = limiter.hit(rule, "a", 1, 3600);
    assertThat(over.allowed()).isFalse();
    assertThat(over.retryAfterSeconds()).isBetween(1L, 3600L);
    assertThat(limiter.hit(rule, "b", 1, 3600).allowed()).isTrue();

    jdbc.update("UPDATE rate_limit_window SET window_start = now() - interval '3 days' WHERE rule = ?", rule);
    sweep.sweep();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM rate_limit_window WHERE rule = ?", Integer.class, rule)).isZero();
  }

  @Test
  void theTokenEndpointAnswers429AfterTheLimitAndOtherPathsAreUntouched() throws Exception {
    jdbc.update("DELETE FROM rate_limit_window WHERE rule IN ('token', 'auth-api')");
    HttpClient client = HttpClient.newHttpClient();
    int limited = 0;
    HttpResponse<String> last = null;
    for (int i = 0; i < 5; i++) {
      last = client.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/token"))
          .header("Content-Type", "application/x-www-form-urlencoded")
          .POST(HttpRequest.BodyPublishers.ofString("grant_type=client_credentials")).build(), HttpResponse.BodyHandlers.ofString());
      if (last.statusCode() == 429) {
        limited++;
      }
    }
    assertThat(limited).isEqualTo(2);
    assertThat(last.headers().firstValue("Retry-After")).isPresent();
    assertThat(last.body()).contains("temporarily_unavailable");
    logs.assertLogged(Severity.WARNING, RateLimitFilter.class.getName(), "ratelimit.exceeded rule=token subject=");

    // A different rule is counted apart, and /health is never limited.
    for (int i = 0; i < 2; i++) {
      assertThat(client.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/auth/step-up"))
          .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(401);
    }
    assertThat(client.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/auth/step-up"))
        .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(429);
    for (int i = 0; i < 6; i++) {
      assertThat(client.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/health")).build(),
          HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(200);
    }
  }
}
