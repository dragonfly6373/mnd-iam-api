package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.GoneException;
import com.mnd.iam.common.exception.UnauthorizedException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.mfa.dto.RecoveryCodes;
import com.mnd.iam.domain.mfa.dto.TotpEnrollment;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** E04-T01: TOTP enrollment, login and step-up verification, recovery codes, lockout, and concurrency on PostgreSQL. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE,
    properties = "spring.datasource.hikari.maximum-pool-size=6")
@Import(PostgresTestConfiguration.class)
class TotpServicePostgresTest {

  private static final String AUDIT = "audit.mfa.factor";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired TotpContract totp;
  @Autowired MfaStatusContract status;
  @Autowired JdbcTemplate jdbc;

  private String identity() {
    String id = "ident_" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_identity (id) VALUES (?)", id);
    return id;
  }

  private static String codeFor(String secret, long offsetSteps) {
    return TotpCodec.totp(secret, OffsetDateTime.now(ZoneOffset.UTC).toEpochSecond() / 30 + offsetSteps);
  }

  /** An identity with an enabled factor; returns {identity, secret, recoveryCodes...}. */
  private record Enabled(String identity, String secret, RecoveryCodes recovery, String factorId) {}

  private Enabled enabled() {
    String identity = identity();
    TotpEnrollment enrollment = totp.enroll(identity);
    RecoveryCodes codes = totp.confirmEnrollment(identity, enrollment.factorId(), codeFor(enrollment.secret(), 0));
    return new Enabled(identity, enrollment.secret(), codes, enrollment.factorId());
  }

  @Test
  void enrollmentThenConfirmationEnablesTheFactorAndReturnsTenRecoveryCodesOnce() {
    String identity = identity();
    TotpEnrollment enrollment = totp.enroll(identity);

    assertThat(enrollment.secret()).hasSize(32);
    assertThat(enrollment.otpauthUri()).startsWith("otpauth://totp/").contains("secret=" + enrollment.secret());
    assertThat(enrollment.toString()).doesNotContain(enrollment.secret());
    assertThat(status.hasEnabledFactor(identity)).isFalse();
    String stored = jdbc.queryForObject("SELECT metadata::text FROM auth_mfa_factor WHERE id = ?", String.class,
        enrollment.factorId());
    assertThat(stored).doesNotContain(enrollment.secret()).contains("encryptedSecret");

    RecoveryCodes codes = totp.confirmEnrollment(identity, enrollment.factorId(), codeFor(enrollment.secret(), 0));

    assertThat(codes.codes()).hasSize(10).doesNotHaveDuplicates();
    assertThat(codes.toString()).doesNotContain(codes.codes().getFirst());
    assertThat(status.hasEnabledFactor(identity)).isTrue();
    assertThat(jdbc.queryForObject("SELECT code_hash FROM auth_mfa_recovery_code WHERE auth_identity_id = ? LIMIT 1",
        String.class, identity)).doesNotContain(codes.codes().getFirst());
    logs.assertLogged(Severity.NOTICE, AUDIT, "mfa.enrolled identity=");
    logs.assertNotContains(enrollment.secret(), codes.codes().getFirst(), enrollment.otpauthUri());
    // An enabled factor cannot be silently replaced.
    assertThatThrownBy(() -> totp.enroll(identity)).isInstanceOf(ConflictException.class);
  }

  @Test
  void aWrongConfirmationCodeFailsAndFiveFailuresLockTheEnrollment() {
    String identity = identity();
    TotpEnrollment enrollment = totp.enroll(identity);
    for (int i = 0; i < 5; i++) {
      assertThatThrownBy(() -> totp.confirmEnrollment(identity, enrollment.factorId(), "000000"))
          .isInstanceOf(UnauthorizedException.class);
    }
    // Locked: even the right code is refused now.
    assertThatThrownBy(() -> totp.confirmEnrollment(identity, enrollment.factorId(), codeFor(enrollment.secret(), 0)))
        .isInstanceOf(UnauthorizedException.class);
    assertThat(status.hasEnabledFactor(identity)).isFalse();
    // Another identity cannot confirm this factor.
    assertThatThrownBy(() -> totp.confirmEnrollment(identity(), enrollment.factorId(), codeFor(enrollment.secret(), 0)))
        .isInstanceOf(UnauthorizedException.class);
  }

  @Test
  void anExpiredPendingEnrollmentIsGoneAndCanBeReplaced() {
    String identity = identity();
    TotpEnrollment enrollment = totp.enroll(identity);
    jdbc.update("UPDATE auth_mfa_factor SET metadata = jsonb_set(metadata, '{enrollmentExpiresAt}', to_jsonb(?::text)) "
        + "WHERE id = ?", OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1).toString(), enrollment.factorId());

    assertThatThrownBy(() -> totp.confirmEnrollment(identity, enrollment.factorId(), codeFor(enrollment.secret(), 0)))
        .isInstanceOf(GoneException.class);

    TotpEnrollment again = totp.enroll(identity);
    assertThat(again.factorId()).isNotEqualTo(enrollment.factorId());
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_mfa_factor WHERE auth_identity_id = ? AND deleted_at IS NULL",
        Integer.class, identity)).isEqualTo(1);
  }

  @Test
  void aTotpCodeIsAcceptedOnceAndAReplayIsRefused() {
    Enabled factor = enabled(); // the confirmation consumed the current counter
    assertThatThrownBy(() -> totp.verifyLogin(factor.identity(), codeFor(factor.secret(), 0), null))
        .as("replay of the confirmation code").isInstanceOf(UnauthorizedException.class);

    totp.verifyLogin(factor.identity(), codeFor(factor.secret(), 1), null);

    assertThatThrownBy(() -> totp.verifyLogin(factor.identity(), codeFor(factor.secret(), 1), null))
        .isInstanceOf(UnauthorizedException.class);
    assertThatThrownBy(() -> totp.verifyLogin(factor.identity(), codeFor(factor.secret(), 0), null))
        .as("an older counter").isInstanceOf(UnauthorizedException.class);
    logs.assertLogged(Severity.NOTICE, AUDIT, "auth.mfa.verified identity=");
  }

  @Test
  void exactlyOneKindOfCodeIsRequired() {
    Enabled factor = enabled();
    String recovery = factor.recovery().codes().getFirst();
    assertThatThrownBy(() -> totp.verifyLogin(factor.identity(), null, null)).isInstanceOf(UnauthorizedException.class);
    assertThatThrownBy(() -> totp.verifyLogin(factor.identity(), codeFor(factor.secret(), 1), recovery))
        .isInstanceOf(UnauthorizedException.class);
    // Nothing was consumed by the refused calls.
    totp.verifyLogin(factor.identity(), null, recovery);
  }

  @Test
  void aRecoveryCodeWorksOnceAndRotationInvalidatesTheRest() {
    Enabled factor = enabled();
    List<String> codes = factor.recovery().codes();

    totp.verifyLogin(factor.identity(), "", codes.get(0).toLowerCase());
    assertThatThrownBy(() -> totp.verifyLogin(factor.identity(), null, codes.get(0)))
        .isInstanceOf(UnauthorizedException.class);

    RecoveryCodes fresh = totp.rotateRecoveryCodes(factor.identity());
    assertThat(fresh.codes()).hasSize(10).doesNotContainAnyElementsOf(codes);
    assertThatThrownBy(() -> totp.verifyLogin(factor.identity(), null, codes.get(1)))
        .isInstanceOf(UnauthorizedException.class);
    totp.verifyLogin(factor.identity(), null, fresh.codes().get(3));
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_mfa_recovery_code WHERE auth_identity_id = ? "
        + "AND deleted_at IS NULL", Integer.class, factor.identity())).isEqualTo(9);
    logs.assertLogged(Severity.NOTICE, AUDIT, "mfa.recoveryCodes.rotated identity=");
    logs.assertNotContains(codes.get(1), fresh.codes().get(3));
  }

  @Test
  void aRecoveryCodeUsedConcurrentlyIsConsumedOnce() throws Exception {
    Enabled factor = enabled();
    String code = factor.recovery().codes().getFirst();
    ExecutorService pool = Executors.newFixedThreadPool(4);
    try {
      List<Callable<Boolean>> attempts = new ArrayList<>();
      for (int i = 0; i < 4; i++) {
        attempts.add(() -> {
          try {
            totp.verifyLogin(factor.identity(), null, code);
            return true;
          } catch (UnauthorizedException e) {
            return false;
          }
        });
      }
      long successes = 0;
      for (Future<Boolean> result : pool.invokeAll(attempts)) {
        successes += result.get() ? 1 : 0;
      }
      assertThat(successes).isEqualTo(1);
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  void fiveFailuresLockTheFactorForFifteenMinutesAndASuccessResetsTheCounter() {
    Enabled factor = enabled();
    for (int i = 0; i < 4; i++) {
      assertThatThrownBy(() -> totp.verifyLogin(factor.identity(), "000000", null)).isInstanceOf(UnauthorizedException.class);
    }
    totp.verifyLogin(factor.identity(), null, factor.recovery().codes().get(1)); // a success resets the count
    for (int i = 0; i < 5; i++) {
      assertThatThrownBy(() -> totp.verifyLogin(factor.identity(), "000000", null)).isInstanceOf(UnauthorizedException.class);
    }
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.mfa.service.TotpService", "auth.mfa.locked identity=");
    logs.assertLogged(Severity.WARNING, AUDIT, "auth.mfa.locked identity=");

    // Locked: a valid code and a valid recovery code are both refused, and step-up too.
    assertThatThrownBy(() -> totp.verifyLogin(factor.identity(), codeFor(factor.secret(), 1), null))
        .isInstanceOf(UnauthorizedException.class);
    assertThatThrownBy(() -> totp.verifyLogin(factor.identity(), null, factor.recovery().codes().getFirst()))
        .isInstanceOf(UnauthorizedException.class);
    assertThat(totp.verifyStepUpCode(factor.identity(), codeFor(factor.secret(), 1))).isFalse();

    // After the lock passes, a valid code works again.
    jdbc.update("UPDATE auth_mfa_factor SET metadata = jsonb_set(metadata, '{lockedUntil}', to_jsonb(?::text)) "
        + "WHERE id = ?", OffsetDateTime.now(ZoneOffset.UTC).minusSeconds(1).toString(), factor.factorId());
    totp.verifyLogin(factor.identity(), codeFor(factor.secret(), 1), null);
  }

  @Test
  void stepUpAcceptsOnlyAFreshTotpCodeOfAnEnabledFactor() {
    Enabled factor = enabled();
    assertThat(totp.verifyStepUpCode(factor.identity(), codeFor(factor.secret(), 1))).isTrue();
    assertThat(totp.verifyStepUpCode(factor.identity(), codeFor(factor.secret(), 1))).as("replay").isFalse();
    assertThat(totp.verifyStepUpCode(factor.identity(), factor.recovery().codes().getFirst())).isFalse();
    assertThat(totp.verifyStepUpCode(identity(), "123456")).as("no factor").isFalse();
    assertThat(totp.verifyStepUpCode("nobody-" + UUID.randomUUID(), "123456")).as("unknown identity").isFalse();
    String pending = identity();
    totp.enroll(pending);
    assertThat(totp.verifyStepUpCode(pending, "123456")).as("pending factor").isFalse();
  }

  @Test
  void aStoreApiFormatFactorKeepsWorking() {
    // The layout store-api's MfaService writes: this service must read it unchanged (E07-T02 copies such rows).
    Enabled factor = enabled();
    String metadata = jdbc.queryForObject("SELECT metadata::text FROM auth_mfa_factor WHERE id = ?", String.class,
        factor.factorId());
    assertThat(metadata).contains("\"encryptedSecret\"", "\"lastCounter\"", "\"enrollmentExpiresAt\"");
    assertThat(jdbc.queryForObject("SELECT provider || '/' || status FROM auth_mfa_factor WHERE id = ?", String.class,
        factor.factorId())).isEqualTo("totp/enabled");
  }
}
