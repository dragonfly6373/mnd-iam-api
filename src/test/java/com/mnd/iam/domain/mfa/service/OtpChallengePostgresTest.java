package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.GoneException;
import com.mnd.iam.common.exception.ServiceUnavailableException;
import com.mnd.iam.common.exception.TooManyRequestsException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.mfa.dto.IssuedOtpChallenge;
import com.mnd.iam.domain.mfa.dto.OtpPurpose;
import com.mnd.iam.domain.mfa.dto.VerifiedOtpChallenge;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;

/** E04-T02: the OTP engine on PostgreSQL: limits, attempts, single use, concurrency, delivery failure, the outbox, and the logs. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(properties = "spring.datasource.hikari.maximum-pool-size=8")
@Import({PostgresTestConfiguration.class, OtpChallengePostgresTest.Delivery.class})
class OtpChallengePostgresTest {

  private static final String AUDIT = "audit.mfa.otp";

  /** The dev sink behind a switch, so a test can make the provider fail or hang. */
  static final class SwitchableDelivery implements PhoneOtpDelivery {
    enum Mode { OK, FAIL, HANG }

    final AtomicReference<Mode> mode = new AtomicReference<>(Mode.OK);
    final DevOtpSink sink;

    SwitchableDelivery(DevOtpSink sink) {
      this.sink = sink;
    }

    @Override
    public String channel() {
      return sink.channel();
    }

    @Override
    public String adapter() {
      return sink.adapter();
    }

    @Override
    public String send(String phone, String code, String challengeId) throws OtpDeliveryUnavailableException {
      switch (mode.get()) {
        case FAIL -> throw new OtpDeliveryUnavailableException("provider says no");
        case HANG -> {
          try {
            Thread.sleep(60_000);
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new OtpDeliveryUnavailableException("interrupted", e);
          }
        }
        default -> { }
      }
      return sink.send(phone, code, challengeId);
    }
  }

  @TestConfiguration
  static class Delivery {
    @Bean
    @Primary
    SwitchableDelivery switchableDelivery(DevOtpSink sink) {
      return new SwitchableDelivery(sink);
    }
  }

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired OtpChallengeContract otp;
  @Autowired OtpOutboxSweepJob sweep;
  @Autowired DevOtpSink sink;
  @Autowired SwitchableDelivery delivery;
  @Autowired IdentityResolutionContract identities;
  @Autowired JdbcTemplate jdbc;

  @BeforeEach
  void working() {
    delivery.mode.set(SwitchableDelivery.Mode.OK);
  }

  private String identity() {
    return identities.provisionFederatedIdentity("stub", "s-" + UUID.randomUUID(), IdentityProvenance.signIn("x")).authIdentityId();
  }

  private static String phone() {
    return "+849" + String.format("%08d", Math.abs(UUID.randomUUID().getMostSignificantBits()) % 100_000_000);
  }

  /** Moves a challenge out of the cooldown (and burst) windows without waiting. */
  private void age(String challengeId, String interval) {
    jdbc.update("UPDATE auth_otp_challenge SET created_at = created_at - ?::interval WHERE id = ?", interval, challengeId);
  }

  @Test
  void aCodeIsIssuedHashedDeliveredAndVerifiedOnceWithoutEverBeingLogged() {
    String identity = identity();
    String phone = phone();

    IssuedOtpChallenge issued = otp.issue(identity, OtpPurpose.PHONE_VERIFICATION, phone, Map.of("purpose", "x"));
    String code = sink.lastCode(phone);

    assertThat(code).matches("\\d{6}");
    assertThat(jdbc.queryForObject("SELECT code_hash FROM auth_otp_challenge WHERE id = ?", String.class, issued.id())).doesNotContain(code);
    assertThat(jdbc.queryForMap("SELECT o.status, o.attempts, o.adapter, c.channel FROM otp_delivery_outbox o "
        + "JOIN auth_otp_challenge c ON c.id = o.challenge_id WHERE o.challenge_id = ?", issued.id()))
        .containsEntry("status", "SENT").containsEntry("attempts", 1).containsEntry("adapter", "dev_sink");
    assertThat(issued.toString()).doesNotContain(phone);

    VerifiedOtpChallenge verified = otp.verify(identity, issued.id(), OtpPurpose.PHONE_VERIFICATION, code);
    assertThat(verified.phoneE164()).isEqualTo(phone);
    assertThat(verified.binding()).containsEntry("purpose", "x");
    assertThatThrownBy(() -> otp.verify(identity, issued.id(), OtpPurpose.PHONE_VERIFICATION, code)).isInstanceOf(ConflictException.class);
    logs.assertLogged(Severity.INFO, "com.mnd.iam.domain.mfa.service.OtpChallengeService", "mfa.otp.challenge.issued purpose=PHONE_VERIFICATION");
    logs.assertNotContains(code, phone);
  }

  @Test
  void aChallengeOfAnotherIdentityOrPurposeIsUnknown() {
    String identity = identity();
    String phone = phone();
    IssuedOtpChallenge issued = otp.issue(identity, OtpPurpose.STEP_UP, phone, null);
    String code = sink.lastCode(phone);

    assertThatThrownBy(() -> otp.verify(identity(), issued.id(), OtpPurpose.STEP_UP, code)).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> otp.verify(identity, issued.id(), OtpPurpose.NEW_DEVICE_LOGIN, code)).isInstanceOf(BadRequestException.class);
    assertThat(otp.verify(identity, issued.id(), OtpPurpose.STEP_UP, code).id()).isEqualTo(issued.id());
  }

  @Test
  void threeWrongCodesKillTheChallengeEvenForTheRightCode() {
    String identity = identity();
    String phone = phone();
    IssuedOtpChallenge issued = otp.issue(identity, OtpPurpose.STEP_UP, phone, null);
    String code = sink.lastCode(phone);
    String wrong = code.equals("000000") ? "111111" : "000000";

    for (int i = 0; i < 3; i++) {
      assertThatThrownBy(() -> otp.verify(identity, issued.id(), OtpPurpose.STEP_UP, wrong)).isInstanceOf(BadRequestException.class);
    }

    assertThat(jdbc.queryForObject("SELECT attempt_count FROM auth_otp_challenge WHERE id = ?", Integer.class, issued.id())).isEqualTo(3);
    assertThatThrownBy(() -> otp.verify(identity, issued.id(), OtpPurpose.STEP_UP, code)).isInstanceOf(BadRequestException.class);
    logs.assertLogged(Severity.WARNING, AUDIT, "auth.otp.failed identity=");
    logs.assertLogged(Severity.WARNING, AUDIT, "auth.otp.exhausted identity=");
    logs.assertNotContains(code, wrong, phone);
  }

  @Test
  void anExpiredChallengeIsGone() {
    String identity = identity();
    String phone = phone();
    IssuedOtpChallenge issued = otp.issue(identity, OtpPurpose.NEW_DEVICE_LOGIN, phone, null);
    jdbc.update("UPDATE auth_otp_challenge SET expires_at = now() - interval '1 second' WHERE id = ?", issued.id());

    assertThatThrownBy(() -> otp.verify(identity, issued.id(), OtpPurpose.NEW_DEVICE_LOGIN, sink.lastCode(phone))).isInstanceOf(GoneException.class);
  }

  @Test
  void theResendCooldownTheBurstAndTheDailyLimitHold() {
    String identity = identity();
    String phone = phone();
    IssuedOtpChallenge first = otp.issue(identity, OtpPurpose.PHONE_VERIFICATION, phone, null);
    assertThatThrownBy(() -> otp.issue(identity, OtpPurpose.PHONE_VERIFICATION, phone, null)).isInstanceOf(TooManyRequestsException.class)
        .hasMessageContaining("recently");

    age(first.id(), "61 seconds");
    IssuedOtpChallenge second = otp.issue(identity, OtpPurpose.PHONE_VERIFICATION, phone, null);
    age(second.id(), "61 seconds");
    // Two sends inside five minutes: the third is a burst.
    assertThatThrownBy(() -> otp.issue(identity, OtpPurpose.PHONE_VERIFICATION, phone, null)).isInstanceOf(TooManyRequestsException.class)
        .hasMessageContaining("Too many");
    // The first send was superseded by the second, so only the second can still be verified.
    assertThat(jdbc.queryForObject("SELECT deleted_at IS NOT NULL FROM auth_otp_challenge WHERE id = ?", Boolean.class, first.id())).isTrue();

    // Daily: five rows in the last day, none in the last five minutes.
    String dailyIdentity = identity();
    String dailyPhone = phone();
    for (int i = 0; i < 5; i++) {
      jdbc.update("INSERT INTO auth_otp_challenge (id, auth_identity_id, purpose, phone_e164, code_hash, expires_at, channel, created_at) "
          + "VALUES (?, ?, 'STEP_UP', ?, 'h', now(), 'ZALO_ZNS', now() - interval '1 hour')", "old-" + UUID.randomUUID(), dailyIdentity, dailyPhone);
    }
    assertThatThrownBy(() -> otp.issue(dailyIdentity, OtpPurpose.STEP_UP, dailyPhone, null)).isInstanceOf(TooManyRequestsException.class)
        .hasMessageContaining("daily");
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.mfa.service.OtpChallengeService", "mfa.otp.issue.rateLimited purpose=PHONE_VERIFICATION reason=cooldown");
    logs.assertNotContains(phone, dailyPhone);
  }

  @Test
  void simultaneousSendsToOnePhoneCreateExactlyOneChallenge() throws Exception {
    String identity = identity();
    String phone = phone();
    ExecutorService pool = Executors.newFixedThreadPool(4);
    CountDownLatch start = new CountDownLatch(1);
    try {
      List<Future<Boolean>> calls = new ArrayList<>();
      for (int i = 0; i < 4; i++) {
        calls.add(pool.submit(() -> {
          start.await();
          try {
            otp.issue(identity, OtpPurpose.PHONE_VERIFICATION, phone, null);
            return true;
          } catch (TooManyRequestsException limited) {
            return false;
          }
        }));
      }
      start.countDown();
      int succeeded = 0;
      for (Future<Boolean> call : calls) {
        succeeded += call.get() ? 1 : 0;
      }
      assertThat(succeeded).isEqualTo(1);
      assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_otp_challenge WHERE phone_e164 = ?", Integer.class, phone)).isEqualTo(1);
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  void aFailedDeliveryIsA503KeepsTheRowForTheLimitsAndMarksTheOutbox() {
    String identity = identity();
    String phone = phone();
    delivery.mode.set(SwitchableDelivery.Mode.FAIL);

    assertThatThrownBy(() -> otp.issue(identity, OtpPurpose.STEP_UP, phone, null)).isInstanceOf(ServiceUnavailableException.class);

    assertThat(jdbc.queryForMap("SELECT o.status, c.deleted_at IS NOT NULL AS dead FROM otp_delivery_outbox o "
        + "JOIN auth_otp_challenge c ON c.id = o.challenge_id WHERE c.phone_e164 = ?", phone))
        .containsEntry("status", "FAILED").containsEntry("dead", true);
    // Still counted: an immediate retry is inside the cooldown.
    delivery.mode.set(SwitchableDelivery.Mode.OK);
    assertThatThrownBy(() -> otp.issue(identity, OtpPurpose.STEP_UP, phone, null)).isInstanceOf(TooManyRequestsException.class);
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.mfa.service.OtpChallengeService", "mfa.otp.delivery.failed purpose=STEP_UP");
    logs.assertNotContains(phone);
  }

  @Test
  void aProviderThatHangsFailsAfterFiveSeconds() {
    String identity = identity();
    String phone = phone();
    delivery.mode.set(SwitchableDelivery.Mode.HANG);
    long started = System.nanoTime();

    assertThatThrownBy(() -> otp.issue(identity, OtpPurpose.STEP_UP, phone, null)).isInstanceOf(ServiceUnavailableException.class);

    long seconds = (System.nanoTime() - started) / 1_000_000_000L;
    assertThat(seconds).isBetween(4L, 12L);
    assertThat(jdbc.queryForObject("SELECT o.failure_class FROM otp_delivery_outbox o JOIN auth_otp_challenge c ON c.id = o.challenge_id "
        + "WHERE c.phone_e164 = ?", String.class, phone)).isEqualTo("TimeoutException");
  }

  @Test
  void aStalePendingOutboxRowIsAbandonedWithItsChallenge() {
    String identity = identity();
    String phone = phone();
    String challenge = "stale-" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_otp_challenge (id, auth_identity_id, purpose, phone_e164, code_hash, expires_at, channel) "
        + "VALUES (?, ?, 'STEP_UP', ?, 'h', now() + interval '5 minutes', 'ZALO_ZNS')", challenge, identity, phone);
    jdbc.update("INSERT INTO otp_delivery_outbox (id, challenge_id, channel, adapter, status, created_at) "
        + "VALUES (?, ?, 'ZALO_ZNS', 'dev_sink', 'PENDING', now() - interval '3 minutes')", "ob-" + UUID.randomUUID(), challenge);

    assertThat(sweep.sweep()).isGreaterThanOrEqualTo(1);

    assertThat(jdbc.queryForObject("SELECT status FROM otp_delivery_outbox WHERE challenge_id = ?", String.class, challenge)).isEqualTo("ABANDONED");
    assertThat(jdbc.queryForObject("SELECT deleted_at IS NOT NULL FROM auth_otp_challenge WHERE id = ?", Boolean.class, challenge)).isTrue();
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.mfa.service.OtpOutboxSweepJob", "mfa.otp.outbox.abandoned count=");
  }

  @Test
  void aPhoneThatIsNotE164IsRejected() {
    String identity = identity();
    assertThatThrownBy(() -> otp.issue(identity, OtpPurpose.STEP_UP, "0912345678", null)).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> otp.issue(identity, OtpPurpose.STEP_UP, null, null)).isInstanceOf(BadRequestException.class);
  }
}
