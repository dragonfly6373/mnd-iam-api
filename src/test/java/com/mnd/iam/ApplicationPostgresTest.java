package com.mnd.iam;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.core.status.Status;
import ch.qos.logback.core.status.StatusUtil;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Arrays;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * Starts the whole application on PostgreSQL 18 (ADR-001 D6, D10). Needs Docker; without it the
 * class is reported as skipped, never as passed.
 */
@Tag("postgres")
@Testcontainers(disabledWithoutDocker = true)
@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "spring.datasource.hikari.maximum-pool-size=2")
class ApplicationPostgresTest {

  @Container
  @ServiceConnection
  static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:18-alpine");

  @Autowired private Environment environment;
  @Autowired private Flyway flyway;
  @Autowired private ApplicationContext context;

  @Test
  void readinessIsReadyOnPostgres() throws Exception {
    HttpResponse<String> response = get("/health/readiness");
    assertThat(response.statusCode()).isEqualTo(200);
    assertThat(response.body()).isEqualTo("ready");
  }

  @Test
  void unknownRoutesAreDeniedWithTheErrorEnvelope() throws Exception {
    // E03-T01 OD3-A: the last security chain denies every path no other chain serves.
    HttpResponse<String> response = get("/no-such-route");
    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(response.body()).contains("\"code\":\"VALIDATION_ERROR\"");
    assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
  }

  @Test
  void noGeneratedInMemoryUser() {
    // Spring Boot's fallback user logs a generated password; the JwtDecoder bean must keep it off.
    assertThat(context.getBeanNamesForType(UserDetailsService.class)).isEmpty();
  }

  @Test
  void flywayAppliedTheBaselineOnStartup() {
    assertThat(flyway.info().pending()).isEmpty();
    assertThat(flyway.info().applied()).extracting(info -> info.getVersion().getVersion())
        .containsExactly("001", "002", "003", "004", "005", "006", "007", "008");
  }

  @Test
  void servesOnJetty() {
    boolean jetty = Arrays.stream(context.getBeanDefinitionNames())
        .map(context::getType)
        .anyMatch(type -> type != null && type.getName().contains("JettyServletWebServerFactory"));
    assertThat(jetty).as("embedded container is Jetty (ADR-001 D4)").isTrue();
  }

  @Test
  void logbackConfigurationLoadedWithoutWarnings() {
    LoggerContext logging = (LoggerContext) LoggerFactory.getILoggerFactory();
    assertThat(new StatusUtil(logging).getHighestLevel(0)).isLessThan(Status.WARN);
  }

  private HttpResponse<String> get(String path) throws Exception {
    String port = environment.getRequiredProperty("local.server.port");
    try (HttpClient client = HttpClient.newHttpClient()) {
      return client.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).build(),
          HttpResponse.BodyHandlers.ofString());
    }
  }
}
