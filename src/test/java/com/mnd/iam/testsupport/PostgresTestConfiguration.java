package com.mnd.iam.testsupport;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.jdbc.autoconfigure.JdbcConnectionDetails;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * PostgreSQL for Spring context tests ({@code @Import} it, together with {@link RequiresDocker}
 * and {@code @Tag("postgres")}). By default Spring starts a PostgreSQL 18 container with the
 * context and caches both, so test classes with the same configuration share one database. Tests
 * must use unique ids and not depend on an empty database.
 *
 * <p>Without Docker, a scratch database can be named instead (a sandbox or CI service container):
 * {@code -Diam.test.postgres.url=jdbc:postgresql://host:5432/scratch_db
 * -Diam.test.postgres.username=... -Diam.test.postgres.password=...}. It must be a database this
 * suite may fill and that nothing else uses; {@link RequiresDocker} then lets the tests run.
 * Tests that need a container of their own (the {@code pg_dump} parity test) still need Docker.
 */
@TestConfiguration(proxyBeanMethods = false)
public class PostgresTestConfiguration {

  static final String EXTERNAL_URL = "iam.test.postgres.url";

  @Bean
  @ServiceConnection
  @ConditionalOnProperty(name = EXTERNAL_URL, matchIfMissing = true, havingValue = "__never__")
  PostgreSQLContainer postgres() {
    return new PostgreSQLContainer("postgres:18-alpine");
  }

  @Bean
  @ConditionalOnProperty(name = EXTERNAL_URL)
  JdbcConnectionDetails externalPostgres(
      @org.springframework.beans.factory.annotation.Value("${" + EXTERNAL_URL + "}") String url,
      @org.springframework.beans.factory.annotation.Value("${iam.test.postgres.username:}") String username,
      @org.springframework.beans.factory.annotation.Value("${iam.test.postgres.password:}") String password) {
    return new JdbcConnectionDetails() {
      @Override
      public String getJdbcUrl() {
        return url;
      }

      @Override
      public String getUsername() {
        return username;
      }

      @Override
      public String getPassword() {
        return password;
      }
    };
  }
}
