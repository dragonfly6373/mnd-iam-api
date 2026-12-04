package com.mnd.iam.migration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * E01-T01: the baseline migrations recreate store-api's 22 IAM tables exactly, and the
 * constraints later tasks rely on behave as in the source system. Runs Flyway directly (no
 * Spring context) on PostgreSQL 18. Needs Docker; without it the class is skipped.
 *
 * <p>The expected schema is {@code schema-parity/store-api-iam-schema.sql}, generated from
 * store-api's migrations by {@code tools/schema-parity/dump-store-api-iam-schema.sh}. A later
 * migration that changes one of these tables must regenerate or deliberately amend it.
 */
@Tag("postgres")
@Testcontainers(disabledWithoutDocker = true)
class BaselineSchemaPostgresTest {

  @Container
  static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:18-alpine");

  private static MigrateResult migration;

  @BeforeAll
  static void migrate() {
    migration = Flyway.configure()
        .dataSource(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword())
        .locations("classpath:db/migration")
        .placeholders(java.util.Map.of("iam_bootstrap_admin_id", "", "iam_bootstrap_admin_email", ""))
        .load()
        .migrate();
  }

  @Test
  void baselineMigrationsApplyOnAnEmptyDatabase() throws Exception {
    assertThat(migration.success).isTrue();
    // The baseline is V001-V006; this repository's own migrations follow from V007.
    assertThat(migration.migrations).extracting(m -> m.version)
        .startsWith("001", "002", "003", "004", "005", "006");
    for (String table : resourceLines("schema-parity/iam-tables.txt")) {
      if (!table.isBlank()) {
        assertThat(queryLong("SELECT count(*) FROM information_schema.tables "
            + "WHERE table_schema = 'public' AND table_name = ?", table)).as(table).isEqualTo(1);
      }
    }
  }

  @Test
  void schemaMatchesStoreApiExactly() throws Exception {
    List<String> command = new ArrayList<>(List.of("pg_dump", "-U", POSTGRES.getUsername(),
        "-d", POSTGRES.getDatabaseName(), "--schema-only", "--no-owner", "--no-privileges"));
    for (String table : resourceLines("schema-parity/iam-tables.txt")) {
      command.add("-t");
      command.add("public.\"" + table + "\"");
    }
    ExecResult dump = POSTGRES.execInContainer(command.toArray(String[]::new));
    assertThat(dump.getExitCode()).as(dump.getStderr()).isZero();

    List<String> actual = normalize(Arrays.asList(dump.getStdout().split("\n", -1)));
    List<String> expected = normalize(resourceLines("schema-parity/store-api-iam-schema.sql"));
    for (int i = 0; i < Math.max(actual.size(), expected.size()); i++) {
      String want = i < expected.size() ? expected.get(i) : "<end>";
      String got = i < actual.size() ? actual.get(i) : "<end>";
      assertThat(got).as("schema line %d differs from store-api's", i + 1).isEqualTo(want);
    }
  }

  @Test
  void activeAccountHoldersAreUniqueByProviderAndExternalId() throws Exception {
    String externalId = unique();
    exec("INSERT INTO account_holder (id, provider_id, external_id) VALUES (?, 'google', ?)", unique(), externalId);
    assertViolation("23505", "INSERT INTO account_holder (id, provider_id, external_id) VALUES (?, 'google', ?)", unique(), externalId);
    exec("UPDATE account_holder SET deleted_at = now() WHERE external_id = ?", externalId);
    exec("INSERT INTO account_holder (id, provider_id, external_id) VALUES (?, 'google', ?)", unique(), externalId);
  }

  @Test
  void providerIdentityUniquenessIncludesSoftDeletedRows() throws Exception {
    String identity = authIdentity();
    String entity = unique();
    exec("INSERT INTO provider_identity (id, entity_id, provider, auth_identity_id) VALUES (?, ?, 'google', ?)", unique(), entity, identity);
    exec("UPDATE provider_identity SET deleted_at = now() WHERE entity_id = ?", entity);
    assertViolation("23505", "INSERT INTO provider_identity (id, entity_id, provider, auth_identity_id) VALUES (?, ?, 'google', ?)", unique(), entity, identity);
  }

  @Test
  void userAndInviteEmailsAreUniqueWhileActive() throws Exception {
    String email = unique() + "@example.test";
    exec("INSERT INTO \"user\" (id, email) VALUES (?, ?)", unique(), email);
    assertViolation("23505", "INSERT INTO \"user\" (id, email) VALUES (?, ?)", unique(), email);
    exec("INSERT INTO invite (id, email, token, expires_at) VALUES (?, ?, ?, now() + interval '1 day')", unique(), email, unique());
    assertViolation("23505", "INSERT INTO invite (id, email, token, expires_at) VALUES (?, ?, ?, now() + interval '1 day')", unique(), email, unique());
  }

  @Test
  void onlyOnePendingOrEnabledMfaFactorPerProvider() throws Exception {
    String identity = authIdentity();
    String sql = "INSERT INTO auth_mfa_factor (id, auth_identity_id, provider, status) VALUES (?, ?, 'totp', ?)";
    exec(sql, unique(), identity, "disabled");
    exec(sql, unique(), identity, "disabled");
    exec(sql, unique(), identity, "enabled");
    assertViolation("23505", sql, unique(), identity, "pending");
  }

  @Test
  void aVerifiedAccountPhoneBelongsToOneIdentityButContactPhonesMayRepeat() throws Exception {
    String phone = "+8490" + (1000000 + (int) (Math.random() * 8999999));
    String sql = "INSERT INTO auth_verification (id, auth_identity_id, entity_id, entity_type, code_provider, requested_at, verified_at) "
        + "VALUES (?, ?, ?, ?, 'zalo_zns', now(), ?::timestamptz)";
    exec(sql, unique(), authIdentity(), phone, "phone", "2026-11-20T00:00:00Z");
    assertViolation("23505", sql, unique(), authIdentity(), phone, "phone", "2026-11-20T00:00:00Z");
    exec(sql, unique(), authIdentity(), phone, "phone", null);
    exec(sql, unique(), authIdentity(), phone, "contact_phone", "2026-11-20T00:00:00Z");
    exec(sql, unique(), authIdentity(), phone, "contact_phone", "2026-11-20T00:00:00Z");
  }

  @Test
  void apiKeyTokensAreUniqueEvenWhenDeletedAndTypesAreChecked() throws Exception {
    String token = unique();
    String sql = "INSERT INTO api_key (id, token, salt, redacted, title, type, created_by, deleted_at) "
        + "VALUES (?, ?, 's', 'r', 't', ?, 'creator', ?::timestamptz)";
    exec(sql, unique(), token, "secret", "2026-11-20T00:00:00Z");
    assertViolation("23505", sql, unique(), token, "publishable", null);
    assertViolation("23514", sql, unique(), unique(), "admin", null);
  }

  @Test
  void stepUpProofsAcceptOnlyKnownActionsAndConsistentMethods() throws Exception {
    String identity = authIdentity();
    String sql = "INSERT INTO auth_step_up_proof (id, auth_identity_id, action, target_ref, proof_hash, method, expires_at) "
        + "VALUES (?, ?, ?, 'store_1', ?, ?, now() + interval '5 minutes')";
    for (String action : List.of("ACCOUNT_PHONE_CHANGE", "STORE_SETTINGS_CHANGE", "PAYMENT_METHOD_CHANGE",
        "PLATFORM_ROLE_CHANGE", "PAYMENT_REFUND")) {
      exec(sql, unique(), identity, action, unique(), "TOTP");
    }
    assertViolation("23514", sql, unique(), identity, "API_KEY_CHANGE", unique(), "TOTP");
    assertViolation("23514", sql, unique(), identity, "PAYMENT_REFUND", unique(), "PHONE_OTP");
  }

  @Test
  void otpChannelAcceptsTheTwoStoreApiValuesOnly() throws Exception {
    String identity = authIdentity();
    String sql = "INSERT INTO auth_otp_challenge (id, auth_identity_id, purpose, phone_e164, code_hash, expires_at, channel) "
        + "VALUES (?, ?, 'STEP_UP', '+84901234567', 'h', now() + interval '5 minutes', ?)";
    exec(sql, unique(), identity, "ZALO_ZNS");
    exec(sql, unique(), identity, "LOCAL_MAIL"); // V015 (store-api V062)
    assertViolation("23514", sql, unique(), identity, "SMS");
  }

  @Test
  void stepUpActionAcceptsIdentityLinkFromV016AndNothingUnknown() throws Exception {
    String identity = authIdentity();
    String sql = "INSERT INTO auth_step_up_proof (id, auth_identity_id, action, target_ref, proof_hash, method, expires_at) "
        + "VALUES (?, ?, ?, 't', ?, 'TOTP', now() + interval '5 minutes')";
    exec(sql, unique(), identity, "PAYMENT_REFUND", unique());
    exec(sql, unique(), identity, "IDENTITY_LINK", unique()); // V016: the one departure from store-api parity (Q15)
    assertViolation("23514", sql, unique(), identity, "IDENTITY_UNLINK", unique());
  }

  @Test
  void deletingAnAuthIdentityCascadesToItsCredentials() throws Exception {
    String identity = authIdentity();
    exec("INSERT INTO provider_identity (id, entity_id, provider, auth_identity_id) VALUES (?, ?, 'google', ?)", unique(), unique(), identity);
    exec("INSERT INTO auth_mfa_factor (id, auth_identity_id, provider, status) VALUES (?, ?, 'totp', 'enabled')", unique(), identity);
    exec("INSERT INTO auth_otp_challenge (id, auth_identity_id, purpose, phone_e164, code_hash, expires_at, channel) "
        + "VALUES (?, ?, 'STEP_UP', '+84901234567', 'h', now() + interval '5 minutes', 'ZALO_ZNS')", unique(), identity);
    exec("DELETE FROM auth_identity WHERE id = ?", identity);
    for (String table : List.of("provider_identity", "auth_mfa_factor", "auth_otp_challenge")) {
      assertThat(queryLong("SELECT count(*) FROM " + table + " WHERE auth_identity_id = ?", identity))
          .as(table).isZero();
    }
  }

  // ---------------------------------------------------------------------------------------------

  private static String unique() {
    return UUID.randomUUID().toString();
  }

  private static String authIdentity() throws SQLException {
    String id = unique();
    exec("INSERT INTO auth_identity (id) VALUES (?)", id);
    return id;
  }

  private static Connection connect() throws SQLException {
    return DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
  }

  private static void exec(String sql, Object... params) throws SQLException {
    try (Connection connection = connect(); PreparedStatement statement = connection.prepareStatement(sql)) {
      for (int i = 0; i < params.length; i++) {
        statement.setObject(i + 1, params[i]);
      }
      statement.executeUpdate();
    }
  }

  private static long queryLong(String sql, Object... params) throws SQLException {
    try (Connection connection = connect(); PreparedStatement statement = connection.prepareStatement(sql)) {
      for (int i = 0; i < params.length; i++) {
        statement.setObject(i + 1, params[i]);
      }
      try (ResultSet result = statement.executeQuery()) {
        result.next();
        return result.getLong(1);
      }
    }
  }

  private static void assertViolation(String sqlState, String sql, Object... params) {
    assertThatThrownBy(() -> exec(sql, params))
        .isInstanceOfSatisfying(SQLException.class, e -> assertThat(e.getSQLState()).isEqualTo(sqlState));
  }

  private static List<String> resourceLines(String path) throws IOException {
    try (InputStream in = BaselineSchemaPostgresTest.class.getClassLoader().getResourceAsStream(path)) {
      assertThat(in).as("test resource " + path).isNotNull();
      return Arrays.asList(new String(in.readAllBytes(), StandardCharsets.UTF_8).split("\n", -1));
    }
  }

  /** Drops the snapshot header, version lines, and pg_dump's per-run restrict keys. */
  private static List<String> normalize(List<String> lines) {
    return lines.stream()
        .filter(line -> !line.startsWith("-- Expected IAM schema")
            && !line.startsWith("-- migration, at store-api commit")
            && !line.startsWith("-- do not edit by hand")
            && !line.startsWith("-- Dumped from")
            && !line.startsWith("-- Dumped by")
            && !line.startsWith("\\restrict")
            && !line.startsWith("\\unrestrict"))
        .toList();
  }
}
