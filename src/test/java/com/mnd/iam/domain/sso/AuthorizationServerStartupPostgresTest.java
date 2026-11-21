package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.Application;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * E03-T01 OD1-A, OD5-A: the whole application refuses to start without a valid issuer or token
 * digest key. The log lines of each failure are asserted in {@code IssuerVerifierTest} and
 * {@code TokenDigesterTest}.
 */
@Tag("postgres")
@Testcontainers(disabledWithoutDocker = true)
class AuthorizationServerStartupPostgresTest {

  @Container
  static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:18-alpine");

  @Test
  void startsWithTheTestConfiguration() {
    try (ConfigurableApplicationContext context = start()) {
      assertThat(context.isActive()).isTrue();
    }
  }

  @Test
  void refusesToStartWithoutAnIssuer() {
    assertThatThrownBy(() -> start("--iam.sso.issuer="))
        .hasStackTraceContaining("Issuer configuration is invalid: IAM_ISSUER_URI (iam.sso.issuer) is not set");
  }

  @Test
  void refusesToStartWithAnIssuerThatEndsWithASlash() {
    assertThatThrownBy(() -> start("--iam.sso.issuer=http://localhost:8081/"))
        .hasStackTraceContaining("must not end with '/'");
  }

  @Test
  void refusesToStartWithAnHttpIssuerInProd() {
    assertThatThrownBy(() -> start("--spring.profiles.active=prod", "--iam.sso.issuer=http://iam.example.com"))
        .hasStackTraceContaining("must use https with the prod profile");
  }

  @Test
  void refusesToStartWithoutATokenDigestKey() {
    assertThatThrownBy(() -> start("--iam.sso.token-digest-key="))
        .hasStackTraceContaining("Token digest key is invalid: IAM_TOKEN_DIGEST_KEY (iam.sso.token-digest-key) is not set");
  }

  private static ConfigurableApplicationContext start(String... extra) {
    List<String> args = new ArrayList<>(List.of(
        "--spring.datasource.url=" + POSTGRES.getJdbcUrl(),
        "--spring.datasource.username=" + POSTGRES.getUsername(),
        "--spring.datasource.password=" + POSTGRES.getPassword(),
        "--spring.datasource.hikari.maximum-pool-size=2"));
    args.addAll(List.of(extra));
    return new SpringApplicationBuilder(Application.class)
        .web(WebApplicationType.SERVLET)
        .properties("server.port=0")
        .run(args.toArray(String[]::new));
  }
}
