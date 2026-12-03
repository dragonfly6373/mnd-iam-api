package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.Application;
import com.mnd.iam.testsupport.RequiresDocker;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * E03-T01 OD1-A, OD5-A and E03-T02 OD1-A, OD2-A, OD4-A: the whole application refuses to start
 * without a valid issuer, token digest key, signing-key encryption key, timing, or recovery
 * setting, bootstraps one key into an empty table, and still starts when the active key cannot be
 * used. The log lines are asserted in the unit and service tests: a started application resets the logging system, which drops a log capture.
 *
 * <p>Each test gets an empty schema of the database
 * ({@code iam.test.postgres.url}, else a container of its own).
 */
@Tag("postgres")
@RequiresDocker
class AuthorizationServerStartupPostgresTest {

  private static final String EXTERNAL_URL = System.getProperty("iam.test.postgres.url");
  private static final String OTHER_KEK = Base64.getEncoder().encodeToString(new byte[32]);

  private static PostgreSQLContainer container;
  @BeforeAll
  static void startContainer() {
    if (EXTERNAL_URL == null) {
      container = new PostgreSQLContainer("postgres:18-alpine");
      container.start();
    }
  }

  @AfterAll
  static void stopContainer() {
    if (container != null) {
      container.stop();
    }
  }

  @Test
  void startsWithTheTestConfigurationAndBootstrapsOneSigningKey() throws Exception {
    Database db = database();
    try (ConfigurableApplicationContext context = start(db)) {
      assertThat(context.isActive()).isTrue();
      assertThat(states(db)).containsExactly("active");
    }
    try (ConfigurableApplicationContext context = start(db)) {
      assertThat(context.isActive()).isTrue();
      assertThat(states(db)).as("a second start generates nothing").containsExactly("active");
    }
  }

  @Test
  void startsWhenTheKeyEncryptionKeyDoesNotMatchTheStoredKeysAndSignsNothing() throws Exception {
    Database db = database();
    try (ConfigurableApplicationContext context = start(db)) {
      assertThat(states(db)).containsExactly("active");
    }
    try (ConfigurableApplicationContext context = start(db, "--iam.sso.signing-keys.encryption-key=" + OTHER_KEK)) {
      assertThat(context.isActive()).isTrue();
      assertThat(states(db)).as("nothing is generated over unusable keys").containsExactly("active");
    }
  }

  @Test
  void recoverGenerateReplacesAnUnusableActiveKey() throws Exception {
    Database db = database();
    try (ConfigurableApplicationContext context = start(db)) {
      assertThat(context.isActive()).isTrue();
    }
    try (ConfigurableApplicationContext context = start(db, "--iam.sso.signing-keys.encryption-key=" + OTHER_KEK,
        "--iam.sso.signing-keys.recover=generate")) {
      assertThat(context.isActive()).isTrue();
      assertThat(states(db)).containsExactlyInAnyOrder("retired", "active");
    }
  }

  @Test
  void theMaintenanceJobIsScheduledWhenSchedulingIsEnabled() throws Exception {
    Database db = database();
    try (ConfigurableApplicationContext context = start(db, "--iam.scheduling.enabled=true")) {
      assertThat(context.getBeansOfType(com.mnd.iam.domain.sso.service.SigningKeyMaintenanceJob.class)).hasSize(1);
      assertThat(context.getBeansOfType(org.springframework.scheduling.config.ScheduledTaskHolder.class)).isNotEmpty();
    }
    try (ConfigurableApplicationContext context = start(database())) {
      assertThat(context.getBeansOfType(com.mnd.iam.domain.sso.service.SigningKeyMaintenanceJob.class)).isEmpty();
    }
  }

  @Test
  void refusesToStartWithoutAnIssuer() throws Exception {
    assertThatThrownBy(() -> start(database(), "--iam.sso.issuer="))
        .hasStackTraceContaining("Issuer configuration is invalid: IAM_ISSUER_URI (iam.sso.issuer) is not set");
  }

  @Test
  void refusesToStartWithAnIssuerThatEndsWithASlash() throws Exception {
    assertThatThrownBy(() -> start(database(), "--iam.sso.issuer=http://localhost:8081/"))
        .hasStackTraceContaining("must not end with '/'");
  }

  @Test
  void refusesToStartWithAnHttpIssuerInProd() throws Exception {
    assertThatThrownBy(() -> start(database(), "--spring.profiles.active=prod", "--iam.otp.dev-sink.enabled=false", "--iam.verification.email.dev-sink.enabled=false",
        "--iam.sso.issuer=http://iam.example.com"))
        .hasStackTraceContaining("must use https with the prod profile");
  }

  @Test
  void refusesToStartWithoutATokenDigestKey() throws Exception {
    assertThatThrownBy(() -> start(database(), "--iam.sso.token-digest-key="))
        .hasStackTraceContaining("Token digest key is invalid: IAM_TOKEN_DIGEST_KEY (iam.sso.token-digest-key) is not set");
  }

  @Test
  void refusesToStartWithoutASigningKeyEncryptionKey() throws Exception {
    assertThatThrownBy(() -> start(database(), "--iam.sso.signing-keys.encryption-key="))
        .hasStackTraceContaining("IAM_SIGNING_KEY_ENCRYPTION_KEY (iam.sso.signing-keys.encryption-key) is not set");
  }

  @Test
  void refusesToStartWithANonBase64OrShortSigningKeyEncryptionKey() throws Exception {
    assertThatThrownBy(() -> start(database(), "--iam.sso.signing-keys.encryption-key=not base64!"))
        .hasStackTraceContaining("is not valid Base64");
    assertThatThrownBy(() -> start(database(),
        "--iam.sso.signing-keys.encryption-key=" + Base64.getEncoder().encodeToString(new byte[31])))
        .hasStackTraceContaining("decodes to 31 bytes; exactly 32 are required");
  }

  @Test
  void refusesToStartWithTimingValuesOutsideTheLifecycleRules() throws Exception {
    assertThatThrownBy(() -> start(database(), "--iam.sso.signing-keys.retired-retention=PT10M"))
        .hasStackTraceContaining("retired");
    assertThatThrownBy(() -> start(database(), "--iam.sso.signing-keys.publish-ahead=PT10M"))
        .hasStackTraceContaining("publish");
    assertThatThrownBy(() -> start(database(), "--iam.sso.signing-keys.rotation-interval=PT12H"))
        .hasStackTraceContaining("rotation");
  }

  @Test
  void refusesToStartWithAnUnknownRecoverValue() throws Exception {
    assertThatThrownBy(() -> start(database(), "--iam.sso.signing-keys.recover=regenerate"))
        .hasStackTraceContaining("recover");
  }

  // ---- helpers ---------------------------------------------------------------------------------

  /** An empty schema of the shared database: its JDBC URL, login, and schema name. */
  private record Database(String url, String username, String password, String schema) {}

  private static Database database() throws SQLException {
    String base = container != null ? container.getJdbcUrl() : EXTERNAL_URL;
    String username = container != null ? container.getUsername() : System.getProperty("iam.test.postgres.username", "");
    String password = container != null ? container.getPassword() : System.getProperty("iam.test.postgres.password", "");
    String schema = "startup_" + UUID.randomUUID().toString().replace('-', '_');
    try (Connection c = DriverManager.getConnection(base, username, password);
        Statement s = c.createStatement()) {
      s.execute("CREATE SCHEMA " + schema);
    }
    String url = base + (base.contains("?") ? "&" : "?") + "currentSchema=" + schema;
    return new Database(url, username, password, schema);
  }

  private static List<String> states(Database db) throws SQLException {
    List<String> states = new ArrayList<>();
    try (Connection c = DriverManager.getConnection(db.url(), db.username(), db.password());
        Statement s = c.createStatement();
        ResultSet r = s.executeQuery("SELECT state FROM signing_key")) {
      while (r.next()) {
        states.add(r.getString(1));
      }
    }
    return states;
  }

  private static ConfigurableApplicationContext start(Database db, String... extra) {
    List<String> args = new ArrayList<>(List.of(
        "--spring.datasource.url=" + db.url(),
        "--spring.datasource.username=" + db.username(),
        "--spring.datasource.password=" + db.password(),
        "--spring.datasource.hikari.maximum-pool-size=2"));
    if (List.of(extra).stream().noneMatch(a -> a.startsWith("--iam.scheduling.enabled="))) {
      args.add("--iam.scheduling.enabled=false");
    }
    if (db.schema() != null) {
      args.add("--spring.flyway.schemas=" + db.schema());
    }
    args.addAll(List.of(extra));
    return new SpringApplicationBuilder(Application.class)
        .web(WebApplicationType.SERVLET)
        .properties("server.port=0")
        .run(args.toArray(String[]::new));
  }
}
