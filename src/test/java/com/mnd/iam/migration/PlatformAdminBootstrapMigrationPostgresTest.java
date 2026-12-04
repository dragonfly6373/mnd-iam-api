package com.mnd.iam.migration;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.testsupport.RequiresDocker;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Map;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * The repeatable migration {@code R__platform_admin_bootstrap.sql} (user decision 2026-12-05 (C5)):
 * empty placeholders write nothing, values write the staff row, a change of only the placeholder
 * values makes Flyway run it again, and an existing row is never touched. Runs Flyway directly in
 * a schema of its own, on {@code iam.test.postgres.url} or else a container.
 */
@Tag("postgres")
@RequiresDocker
class PlatformAdminBootstrapMigrationPostgresTest {

  private static final String EXTERNAL_URL = System.getProperty("iam.test.postgres.url");
  private static PostgreSQLContainer container;

  @BeforeAll
  static void start() {
    if (EXTERNAL_URL == null) {
      container = new PostgreSQLContainer("postgres:18-alpine");
      container.start();
    }
  }

  @AfterAll
  static void stop() {
    if (container != null) {
      container.stop();
    }
  }

  @Test
  void emptyPlaceholdersAreANoOp() throws Exception {
    String schema = newSchema();
    MigrateResult result = migrate(schema, "", "");
    assertThat(result.success).isTrue();
    assertThat(users(schema)).isZero();
    // One of the two empty is also a no-op.
    migrate(schema, "id-only", "");
    assertThat(users(schema)).isZero();
  }

  @Test
  void valuesWriteTheStaffRowOnceAndAnExistingRowIsNeverTouched() throws Exception {
    String schema = newSchema();
    migrate(schema, "", "");
    migrate(schema, "admin-1", "first@example.test");
    assertThat(email(schema, "admin-1")).isEqualTo("first@example.test");
    // Same id, another email: the repeatable migration runs again and does nothing (ON CONFLICT).
    migrate(schema, "admin-1", "other@example.test");
    assertThat(email(schema, "admin-1")).isEqualTo("first@example.test");
    assertThat(users(schema)).isEqualTo(1);
  }

  @Test
  void aChangeOfOnlyThePlaceholderValuesRunsTheMigrationAgain() throws Exception {
    String schema = newSchema();
    migrate(schema, "", "");
    MigrateResult second = migrate(schema, "admin-2", "second@example.test");
    assertThat(second.migrationsExecuted).as("the placeholder change re-runs the repeatable migration").isEqualTo(1);
    MigrateResult third = migrate(schema, "admin-2", "second@example.test");
    assertThat(third.migrationsExecuted).as("same values: nothing to do").isZero();
    MigrateResult fourth = migrate(schema, "admin-3", "third@example.test");
    assertThat(fourth.migrationsExecuted).isEqualTo(1);
    assertThat(users(schema)).isEqualTo(2);
  }


  // ---- helpers ---------------------------------------------------------------------------------

  private static String base() {
    return container != null ? container.getJdbcUrl() : EXTERNAL_URL;
  }

  private static String username() {
    return container != null ? container.getUsername() : System.getProperty("iam.test.postgres.username", "");
  }

  private static String password() {
    return container != null ? container.getPassword() : System.getProperty("iam.test.postgres.password", "");
  }

  private static String newSchema() throws SQLException {
    String schema = "bootstrap_" + UUID.randomUUID().toString().replace('-', '_');
    try (Connection c = DriverManager.getConnection(base(), username(), password());
        Statement s = c.createStatement()) {
      s.execute("CREATE SCHEMA " + schema);
    }
    return schema;
  }

  private static MigrateResult migrate(String schema, String id, String email) {
    return Flyway.configure()
        .dataSource(base(), username(), password())
        .schemas(schema)
        .locations("classpath:db/migration")
        .placeholders(Map.of("iam_bootstrap_admin_id", id, "iam_bootstrap_admin_email", email))
        .load()
        .migrate();
  }

  private static long users(String schema) throws SQLException {
    try (Connection c = DriverManager.getConnection(base(), username(), password());
        Statement s = c.createStatement();
        ResultSet r = s.executeQuery("SELECT count(*) FROM " + schema + ".\"user\"")) {
      r.next();
      return r.getLong(1);
    }
  }

  private static String email(String schema, String id) throws SQLException {
    try (Connection c = DriverManager.getConnection(base(), username(), password());
        Statement s = c.createStatement();
        ResultSet r = s.executeQuery("SELECT email FROM " + schema + ".\"user\" WHERE id = '" + id + "'")) {
      return r.next() ? r.getString(1) : null;
    }
  }
}
