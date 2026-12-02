package com.mnd.iam.domain.sso.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.sso.dto.SigningKeyState;
import com.mnd.iam.domain.sso.dto.SigningKeyView;
import com.mnd.iam.domain.sso.repository.SigningKeyRepository;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.MutableClock;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * E03-T02 on PostgreSQL 18: storage (OD1-A), lifecycle and timing (OD2-A), maintenance and its
 * concurrency (OD3-A), bootstrap, missing and undecryptable keys, recovery (OD4-A), and operator
 * operations (OD6-A).
 *
 * <p>Key state is global, so each test empties {@code signing_key}, drives its own service
 * instances on a hand-moved clock, and leaves a freshly bootstrapped key for the other tests.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class SigningKeyServicePostgresTest {

  private static final String SERVICE = SigningKeyService.class.getName();
  private static final String AUDIT = "audit.sso.signing_key";
  private static final String KEK = Base64.getEncoder().encodeToString(bytes(32, 0x21));
  private static final String OTHER_KEK = Base64.getEncoder().encodeToString(bytes(32, 0x51));
  private static final Instant T0 = Instant.parse("2026-11-21T08:00:00Z");
  private static final Duration INTERVAL = Duration.ofDays(90);
  private static final Duration AHEAD = Duration.ofHours(24);
  private static final Duration RETENTION = Duration.ofHours(24);

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired SigningKeyRepository repository;
  @Autowired PlatformTransactionManager transactionManager;
  @Autowired JdbcTemplate jdbc;
  @Autowired SigningKeyService contextKeys;

  private final MutableClock clock = new MutableClock(T0);

  @BeforeEach
  void emptyTheTable() {
    jdbc.update("DELETE FROM signing_key");
  }

  @AfterEach
  void leaveAKeyForOtherTests() {
    jdbc.update("DELETE FROM signing_key");
    contextKeys.initialize();
  }

  // ---- bootstrap and storage -------------------------------------------------------------------

  @Test
  void anEmptyTableGetsOneActiveKeyAndASecondStartGeneratesNothing() throws Exception {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    RSAKey active = keys.activeKey();
    assertThat(states()).containsExactly("active");
    assertThat(active.getKeyID()).isEqualTo(active.toPublicJWK().computeThumbprint("SHA-256").toString());
    assertThat(active.getAlgorithm().getName()).isEqualTo("RS256");
    assertThat(active.getKeyUse().identifier()).isEqualTo("sig");
    assertThat(active.size()).isEqualTo(2048);
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.created kid=" + active.getKeyID()
        + " algorithm=RS256 bits=2048 cause=bootstrap");
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.activated kid=" + active.getKeyID()
        + " cause=bootstrap prePublished=false");
    logs.assertLogged(Severity.INFO, SERVICE, "sso.signing_keys.loaded active=" + active.getKeyID() + " published=1");

    service(KEK, "").initialize();
    assertThat(states()).containsExactly("active");
  }

  @Test
  void theRowHoldsNoPlaintextPrivateKeyAndThePublicJwkHasNoPrivateMember() throws Exception {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    RSAKey active = keys.activeKey();
    byte[] pkcs8 = active.toRSAPrivateKey().getEncoded();
    String d = active.getPrivateExponent().toString();
    String row = jdbc.queryForObject("SELECT row_to_json(k)::text FROM signing_key k", String.class);
    // row_to_json writes bytea as \x<hex>.
    assertThat(row).doesNotContain(HexFormat.of().formatHex(pkcs8))
        .doesNotContain(HexFormat.of().formatHex(pkcs8, 0, 64))
        .doesNotContain(d)
        .doesNotContain(Base64.getEncoder().encodeToString(pkcs8));
    JWK stored = JWK.parse(jdbc.queryForObject("SELECT public_jwk::text FROM signing_key", String.class));
    assertThat(stored.isPrivate()).isFalse();
    assertThat(stored.toJSONObject()).doesNotContainKeys("d", "p", "q", "dp", "dq", "qi");
    logs.assertNotContains(d, Base64.getEncoder().encodeToString(pkcs8), KEK);
  }

  @Test
  void theDatabaseRefusesAPrivateJwkASecondActiveKeyAndAMissingCiphertext() {
    service(KEK, "").initialize();
    String kid = repository.findByState(SigningKeyState.ACTIVE).orElseThrow().getKid();
    assertThatThrownBy(() -> insert("k-private", "next", "{\"kty\":\"RSA\",\"kid\":\"k-private\",\"d\":\"x\"}", "'\\x00'"))
        .isInstanceOf(DataIntegrityViolationException.class);
    assertThatThrownBy(() -> insert("k-two", "active", "{\"kty\":\"RSA\",\"kid\":\"k-two\"}", "'\\x00'"))
        .isInstanceOf(DataIntegrityViolationException.class);
    assertThatThrownBy(() -> insert("k-plain", "next", "{\"kty\":\"RSA\",\"kid\":\"k-plain\"}", "NULL"))
        .isInstanceOf(DataIntegrityViolationException.class);
    insert("k-next", "next", "{\"kty\":\"RSA\",\"kid\":\"k-next\"}", "'\\x00'");
    assertThatThrownBy(() -> insert("k-next-2", "next", "{\"kty\":\"RSA\",\"kid\":\"k-next-2\"}", "'\\x00'"))
        .isInstanceOf(DataIntegrityViolationException.class);
    assertThat(kid).isNotBlank();
  }

  // ---- rotation (epic acceptance; the token-level check is in SigningKeyEndpointsPostgresTest) ----

  @Test
  void aRotationPrePublishesPromotesRetiresAndFinallyExpiresTheOldKey() {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    String first = keys.activeKey().getKeyID();

    clock.set(T0.plus(INTERVAL).minus(AHEAD).minusSeconds(1));
    assertThat(keys.runMaintenance()).isZero();
    assertThat(published(keys)).containsExactly(first);

    clock.set(T0.plus(INTERVAL).minus(AHEAD));
    assertThat(keys.runMaintenance()).isEqualTo(1);
    String second = repository.findByState(SigningKeyState.NEXT).orElseThrow().getKid();
    assertThat(published(keys)).containsExactlyInAnyOrder(first, second);
    assertThat(keys.activeKey().getKeyID()).isEqualTo(first);
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.created kid=" + second + " algorithm=RS256 bits=2048 "
        + "cause=rotationDue");

    clock.set(T0.plus(INTERVAL));
    assertThat(keys.runMaintenance()).isEqualTo(1);
    assertThat(keys.activeKey().getKeyID()).isEqualTo(second);
    assertThat(published(keys)).containsExactlyInAnyOrder(first, second);
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.retired kid=" + first + " cause=rotationDue");
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.activated kid=" + second
        + " cause=rotationDue prePublished=true");
    logs.assertLogged(Severity.INFO, SERVICE, "sso.signing_keys.maintenance.done changes=1");

    // Still published one second before the retention ends; JWKS filters by time even before maintenance runs.
    clock.set(T0.plus(INTERVAL).plus(RETENTION).minusSeconds(1));
    assertThat(published(keys)).containsExactlyInAnyOrder(first, second);
    clock.set(T0.plus(INTERVAL).plus(RETENTION));
    keys.reload();
    assertThat(published(keys)).containsExactly(second);
    assertThat(keys.runMaintenance()).isEqualTo(1);
    assertThat(jdbc.queryForObject("SELECT state || ':' || (private_key_ciphertext IS NULL) FROM signing_key "
        + "WHERE kid = ?", String.class, first)).isEqualTo("expired:true");
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.expired kid=" + first);
  }

  @Test
  void aNextKeyIsNotPromotedBeforeItHasBeenPublishedForThePublishAheadPeriod() {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    String first = keys.activeKey().getKeyID();
    // The service was down: at the due time there is no next key yet.
    clock.set(T0.plus(INTERVAL).plusSeconds(10));
    keys.runMaintenance();
    String second = repository.findByState(SigningKeyState.NEXT).orElseThrow().getKid();
    clock.advance(AHEAD.minusSeconds(1));
    keys.runMaintenance();
    assertThat(keys.activeKey().getKeyID()).isEqualTo(first);
    clock.advance(Duration.ofSeconds(1));
    keys.runMaintenance();
    assertThat(keys.activeKey().getKeyID()).isEqualTo(second);
  }

  @Test
  void aSecondInstanceSkipsMaintenanceWhileTheActiveKeyIsClaimed() throws Exception {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    clock.set(T0.plus(INTERVAL).minus(AHEAD));
    ExecutorService other = Executors.newSingleThreadExecutor();
    try {
      Integer changed = new TransactionTemplate(transactionManager).execute(status -> {
        assertThat(repository.claimActive()).isPresent();
        Future<Integer> second = other.submit(() -> service(KEK, "").runMaintenance());
        try {
          return second.get(30, TimeUnit.SECONDS);
        } catch (Exception e) {
          throw new IllegalStateException(e);
        }
      });
      assertThat(changed).isZero();
    } finally {
      other.shutdownNow();
    }
    assertThat(states()).containsExactly("active");
    logs.assertLogged(Severity.DEBUG, SERVICE, "sso.signing_keys.maintenance.skipped reason=claimedByAnotherInstance");
  }

  @Test
  void parallelMaintenanceRunsLeaveOneActiveAndAtMostOneNextKey() throws Exception {
    service(KEK, "").initialize();
    clock.set(T0.plus(INTERVAL).minus(AHEAD));
    int instances = 6;
    ExecutorService pool = Executors.newFixedThreadPool(instances);
    CountDownLatch start = new CountDownLatch(1);
    List<Future<Integer>> runs = new ArrayList<>();
    try {
      for (int i = 0; i < instances; i++) {
        SigningKeyService instance = service(KEK, "");
        runs.add(pool.submit(() -> {
          start.await();
          return instance.runMaintenance();
        }));
      }
      start.countDown();
      int total = 0;
      for (Future<Integer> run : runs) {
        total += run.get(60, TimeUnit.SECONDS);
      }
      assertThat(total).isEqualTo(1);
    } finally {
      pool.shutdownNow();
    }
    assertThat(states()).containsExactlyInAnyOrder("active", "next");
    logs.assertNothingAtOrAbove(Severity.ERROR, SERVICE);
  }

  // ---- no usable active key (OD4-A, F32) ---------------------------------------------------------

  @Test
  void aWrongKekBlocksIssuanceWithAnAlertButStillPublishesThePublicKeys() {
    SigningKeyService original = service(KEK, "");
    original.initialize();
    String kid = original.activeKey().getKeyID();

    SigningKeyService wrong = service(OTHER_KEK, "");
    wrong.initialize();
    logs.assertLogged(Severity.ALERT, SERVICE, "sso.signing_key.unavailable reason=keyEncryptionKeyMismatch kid=" + kid
        + " effect=issuanceBlocked action=restoreTheKeyEncryptionKeyOrRecover suppressed=0");
    assertThat(published(wrong)).containsExactly(kid);
    assertThatThrownBy(wrong::activeKey).isInstanceOfSatisfying(SigningKeyUnavailableException.class,
        e -> assertThat(e.reason()).isEqualTo("keyEncryptionKeyMismatch"));
    assertThat(states()).containsExactly("active");
    logs.assertNotContains(KEK, OTHER_KEK);
  }

  @Test
  void aDamagedCiphertextIsReportedAsUndecryptable() {
    service(KEK, "").initialize();
    jdbc.update("UPDATE signing_key SET private_key_ciphertext = set_byte(private_key_ciphertext, 40, "
        + "get_byte(private_key_ciphertext, 40) # 1)");
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    logs.assertLogged(Severity.ALERT, SERVICE, "sso.signing_key.unavailable reason=undecryptable");
    assertThatThrownBy(keys::activeKey).isInstanceOf(SigningKeyUnavailableException.class);
    assertThat(published(keys)).hasSize(1);
  }

  @Test
  void noActiveKeyIsReportedAsMissingAndNothingIsGenerated() {
    service(KEK, "").initialize();
    jdbc.update("UPDATE signing_key SET state = 'retired', retired_at = ?, expires_at = ?",
        java.sql.Timestamp.from(T0), java.sql.Timestamp.from(T0.plus(RETENTION)));
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    logs.assertLogged(Severity.ALERT, SERVICE, "sso.signing_key.unavailable reason=missing kid=null "
        + "effect=issuanceBlocked action=setIamSigningKeyRecoverToGenerate");
    assertThat(states()).containsExactly("retired");
    assertThat(published(keys)).hasSize(1);
  }

  @Test
  void blockedIssuanceAlertsAtMostOncePerMinuteWithTheSuppressedCount() {
    service(KEK, "").initialize();
    SigningKeyService wrong = service(OTHER_KEK, "");
    wrong.initialize();
    for (int i = 0; i < 3; i++) {
      assertThatThrownBy(wrong::activeKey).isInstanceOf(SigningKeyUnavailableException.class);
    }
    assertThat(alerts()).hasSize(1);
    clock.advance(Duration.ofSeconds(61));
    assertThatThrownBy(wrong::activeKey).isInstanceOf(SigningKeyUnavailableException.class);
    assertThat(alerts()).hasSize(2);
    assertThat(alerts().get(1)).endsWith("suppressed=3");
  }

  @Test
  void aUsableNextKeyTakesOverWhenTheActiveKeyIsMissing() {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    SigningKeyView next = keys.rotateNow("operator-1", "drill", false);
    jdbc.update("UPDATE signing_key SET state = 'retired', retired_at = ?, expires_at = ? WHERE state = 'active'",
        java.sql.Timestamp.from(T0), java.sql.Timestamp.from(T0.plus(RETENTION)));
    assertThat(keys.runMaintenance()).isEqualTo(1);
    assertThat(keys.activeKey().getKeyID()).isEqualTo(next.kid());
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.activated kid=" + next.kid() + " cause=activeMissing");
  }

  @Test
  void recoverReplacesAnUnusableActiveKeyAndKeepsItPublishedUntilItExpires() {
    SigningKeyService original = service(KEK, "");
    original.initialize();
    String old = original.activeKey().getKeyID();

    SigningKeyService recovered = service(OTHER_KEK, SigningKeyService.RECOVER_GENERATE);
    recovered.initialize();
    String fresh = recovered.activeKey().getKeyID();
    assertThat(fresh).isNotEqualTo(old);
    assertThat(published(recovered)).containsExactlyInAnyOrder(old, fresh);
    assertThat(states()).containsExactlyInAnyOrder("active", "retired");
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.recovered kid=" + fresh + " previous=" + old
        + " action=unsetIamSigningKeyRecover");
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.retired kid=" + old + " cause=recover");
  }

  @Test
  void recoverIsIgnoredWhenTheActiveKeyIsUsable() {
    service(KEK, "").initialize();
    service(KEK, SigningKeyService.RECOVER_GENERATE).initialize();
    assertThat(states()).containsExactly("active");
    logs.assertLogged(Severity.INFO, SERVICE, "sso.signing_keys.recover.ignored reason=activeKeyUsable");
  }

  @Test
  void anInvalidRecoverValueFailsStartup() {
    assertThatThrownBy(() -> service(KEK, "yes")).isInstanceOf(IllegalStateException.class);
    logs.assertLogged(Severity.CRITICAL, SERVICE, "sso.startup.failed problems=1 reason=invalidSigningKeyRecover");
  }

  @Test
  void issuanceIsLoggedAsRestoredOnceAUsableKeyIsBack() {
    service(KEK, "").initialize();
    SigningKeyService wrong = service(OTHER_KEK, "");
    wrong.initialize();
    service(KEK, "").revoke(repository.findByState(SigningKeyState.ACTIVE).orElseThrow().getKid(), "op", "drill");
    // The replacement is encrypted under KEK, so still unusable for OTHER_KEK; a recovery fixes it.
    SigningKeyService fixed = service(OTHER_KEK, SigningKeyService.RECOVER_GENERATE);
    fixed.initialize();
    wrong.reload();
    logs.assertLogged(Severity.NOTICE, SERVICE, "sso.signing_key.available kid=" + fixed.activeKey().getKeyID());
  }

  // ---- operator operations (OD6-A) ---------------------------------------------------------------

  @Test
  void rotateNowPublishesANextKeyThatSignsAfterThePublishAheadPeriod() {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    String first = keys.activeKey().getKeyID();
    SigningKeyView next = keys.rotateNow("operator-1", "scheduled drill", false);
    assertThat(next.state()).isEqualTo(SigningKeyState.NEXT);
    assertThat(keys.activeKey().getKeyID()).isEqualTo(first);
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.rotation_requested kid=" + first
        + " actor=operator-1 reason=\"scheduled drill\" immediate=false");
    clock.advance(AHEAD);
    keys.runMaintenance();
    assertThat(keys.activeKey().getKeyID()).isEqualTo(next.kid());
  }

  @Test
  void rotateNowImmediatePromotesTheNextKeyOrAFreshOne() {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    String first = keys.activeKey().getKeyID();
    SigningKeyView second = keys.rotateNow("operator-1", "now", true);
    assertThat(second.state()).isEqualTo(SigningKeyState.ACTIVE);
    assertThat(keys.activeKey().getKeyID()).isEqualTo(second.kid()).isNotEqualTo(first);
    assertThat(published(keys)).containsExactlyInAnyOrder(first, second.kid());

    SigningKeyView next = keys.rotateNow("operator-1", "pre", false);
    SigningKeyView third = keys.rotateNow("operator-1", "now", true);
    assertThat(third.kid()).isEqualTo(next.kid());
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.activated kid=" + third.kid()
        + " cause=rotateNow prePublished=false");
  }

  @Test
  void revokingARetiredKeyRemovesItFromJwksAtOnce() {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    String first = keys.activeKey().getKeyID();
    keys.rotateNow("operator-1", "now", true);
    assertThat(published(keys)).contains(first);

    SigningKeyView revoked = keys.revoke(first, "operator-1", "leaked\nbackup");
    assertThat(revoked.state()).isEqualTo(SigningKeyState.REVOKED);
    assertThat(published(keys)).doesNotContain(first);
    assertThat(jdbc.queryForObject("SELECT private_key_ciphertext IS NULL FROM signing_key WHERE kid = ?",
        Boolean.class, first)).isTrue();
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.revoked kid=" + first
        + " previousState=retired actor=operator-1 reason=\"leaked_backup\"");
    logs.assertNothingAtOrAbove(Severity.ERROR, SERVICE);

    assertThat(keys.revoke(first, "operator-1", "again").state()).isEqualTo(SigningKeyState.REVOKED);
    logs.assertLogged(Severity.INFO, SERVICE, "sso.signing_key.revoke.unchanged kid=" + first + " state=revoked");
  }

  @Test
  void revokingTheActiveKeyReplacesItAndAlerts() {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    String first = keys.activeKey().getKeyID();
    keys.revoke(first, "operator-1", "compromised");
    String replacement = keys.activeKey().getKeyID();
    assertThat(replacement).isNotEqualTo(first);
    assertThat(published(keys)).containsExactly(replacement);
    logs.assertLogged(Severity.ALERT, SERVICE, "sso.signing_key.active_revoked kid=" + first + " replacement="
        + replacement + " effect=tokensSignedByItNoLongerVerify");
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.signing_key.activated kid=" + replacement + " cause=activeRevoked");
  }

  @Test
  void revokingAnUnknownKeyIsNotFound() {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    assertThatThrownBy(() -> keys.revoke("no-such-kid", "operator-1", "typo"))
        .isInstanceOf(ResourceNotFoundException.class);
    logs.assertLogged(Severity.INFO, SERVICE, "sso.signing_key.revoke.not_found kid=no-such-kid");
  }

  @Test
  void anUnusableNextKeyBlocksPromotionWithAnAlertAndIsReplacedOnImmediateRotation() {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    String first = keys.activeKey().getKeyID();
    SigningKeyView next = keys.rotateNow("operator-1", "pre", false);
    jdbc.update("UPDATE signing_key SET private_key_ciphertext = set_byte(private_key_ciphertext, 40, "
        + "get_byte(private_key_ciphertext, 40) # 1) WHERE state = 'next'");
    clock.advance(AHEAD);
    keys.runMaintenance();
    assertThat(keys.activeKey().getKeyID()).isEqualTo(first);
    logs.assertLogged(Severity.ALERT, SERVICE, "sso.signing_key.unavailable reason=nextUnusable kid=" + next.kid());

    SigningKeyView fresh = keys.rotateNow("operator-1", "replace", true);
    assertThat(fresh.kid()).isNotIn(first, next.kid());
    assertThat(jdbc.queryForObject("SELECT state FROM signing_key WHERE kid = ?", String.class, next.kid()))
        .isEqualTo("revoked");
  }

  @Test
  void listPublishedReturnsMetadataOnly() {
    SigningKeyService keys = service(KEK, "");
    keys.initialize();
    keys.rotateNow("operator-1", "pre", false);
    List<SigningKeyView> views = keys.listPublished();
    assertThat(views).extracting(SigningKeyView::state)
        .containsExactlyInAnyOrder(SigningKeyState.ACTIVE, SigningKeyState.NEXT);
    assertThat(SigningKeyView.class.getRecordComponents()).extracting(c -> c.getName())
        .doesNotContain("privateKeyCiphertext", "kekFingerprint", "publicJwk");
    logs.assertLogged(Severity.INFO, SERVICE, "sso.signing_keys.listed count=2");
  }

  // ---- helpers -----------------------------------------------------------------------------------

  private SigningKeyService service(String kek, String recover) {
    return new SigningKeyService(repository, new SigningKeyEncryptor(kek),
        SigningKeySettings.verify("P90D", "PT24H", "PT24H"), new TransactionTemplate(transactionManager), clock, recover);
  }

  private List<String> states() {
    return jdbc.queryForList("SELECT state FROM signing_key ORDER BY state", String.class);
  }

  private static List<String> published(SigningKeyService keys) {
    return keys.publishedKeys().getKeys().stream().map(JWK::getKeyID).toList();
  }

  private List<String> alerts() {
    return logs.events().stream()
        .filter(event -> event.getLoggerName().equals(SERVICE))
        .map(event -> event.getFormattedMessage())
        .filter(message -> message.startsWith("sso.signing_key.unavailable reason=keyEncryptionKeyMismatch"))
        .toList();
  }

  private void insert(String kid, String state, String jwk, String ciphertext) {
    jdbc.update("INSERT INTO signing_key (kid, algorithm, state, public_jwk, private_key_ciphertext, kek_fingerprint, "
        + "created_at, published_at) VALUES (?, 'RS256', ?, ?::jsonb, " + ciphertext + ", '\\x0001020304050607', "
        + "now(), now())", kid, state, jwk);
  }

  private static byte[] bytes(int length, int start) {
    byte[] bytes = new byte[length];
    for (int i = 0; i < length; i++) {
      bytes[i] = (byte) (start + i);
    }
    return bytes;
  }
}
