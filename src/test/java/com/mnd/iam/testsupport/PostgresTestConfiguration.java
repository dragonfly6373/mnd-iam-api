package com.mnd.iam.testsupport;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * PostgreSQL 18 for Spring context tests ({@code @Import} it, together with {@link RequiresDocker}
 * and {@code @Tag("postgres")}). Spring starts the container with the context and caches both, so
 * test classes with the same configuration share one database. Tests must use unique ids and not
 * depend on an empty database.
 */
@TestConfiguration(proxyBeanMethods = false)
public class PostgresTestConfiguration {

  @Bean
  @ServiceConnection
  PostgreSQLContainer postgres() {
    return new PostgreSQLContainer("postgres:18-alpine");
  }
}
