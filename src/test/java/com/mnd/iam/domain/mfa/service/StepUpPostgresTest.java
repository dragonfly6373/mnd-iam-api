package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.api.ApiErrorCode;
import com.mnd.iam.common.exception.ApiException;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.dto.StepUpMethod;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import com.mnd.iam.domain.mfa.dto.StepUpProof;
import com.mnd.iam.domain.mfa.dto.TotpEnrollment;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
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

/** E04-T05: step-up proofs on PostgreSQL: both methods, single use under concurrency, bindings, expiry, and the logs. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(properties = "spring.datasource.hikari.maximum-pool-size=8")
@Import(PostgresTestConfiguration.class)
class StepUpPostgresTest {

  private static final String AUDIT = "audit.mfa.step_up";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired StepUpContract stepUp;
  @Autowired TotpContract totp;
  @Autowired DevOtpSink sink;
  @Autowired IdentityResolutionContract identities;
  @Autowired JdbcTemplate jdbc;

  private record Person(String id, String secret) {}

  private Person person(boolean withFactor) {
    String id = identities.provisionFederatedIdentity("stub", "s-" + UUID.randomUUID(), IdentityProvenance.signIn("x")).authIdentityId();
    if (!withFactor) {
      return new Person(id, null);
    }
    TotpEnrollment enrollment = totp.enroll(id);
    totp.confirmEnrollment(id, enrollment.factorId(), TotpTestCodes.code(enrollment.secret(), 0));
    return new Person(id, enrollment.secret());
  }

  private static String phone() {
    return "+849" + String.format("%08d", Math.abs(UUID.randomUUID().getMostSignificantBits()) % 100_000_000);
  }

  private void verifyPhone(String identity, String phone) {
    jdbc.update("INSERT INTO auth_verification (id, auth_identity_id, entity_id, entity_type, code_provider, verified_at, requested_at) "
        + "VALUES (?, ?, ?, 'phone', 'zalo', now(), now())", "v-" + UUID.randomUUID(), identity, phone);
  }

  private void assertStepUpRequired(Runnable call) {
    assertThatThrownBy(call::run).isInstanceOfSatisfying(ForbiddenException.class, e -> {
      assertThat(e.getCode()).isEqualTo(ApiErrorCode.STEP_UP_REQUIRED);
    });
  }

  @Test
  void aTotpProofIsBoundToIdentityActionAndTargetAndWorksOnce() {
    Person person = person(true);
    String store = "store_" + UUID.randomUUID();

    StepUpProof proof = stepUp.completeTotp(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, store, TotpTestCodes.code(person.secret(), 1));

    assertThat(proof.method()).isEqualTo(StepUpMethod.TOTP);
    assertThat(proof.toString()).doesNotContain(proof.stepUpToken());
    assertThat(jdbc.queryForObject("SELECT proof_hash FROM auth_step_up_proof WHERE auth_identity_id = ?", String.class, person.id()))
        .isNotEqualTo(proof.stepUpToken()).doesNotContain(proof.stepUpToken());
    // Another target, another action, another identity: refused and not consumed.
    assertStepUpRequired(() -> stepUp.consume(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, "other_store", proof.stepUpToken()));
    assertStepUpRequired(() -> stepUp.consume(person.id(), StepUpAction.PAYMENT_REFUND, store, proof.stepUpToken()));
    assertStepUpRequired(() -> stepUp.consume(person(false).id(), StepUpAction.STORE_SETTINGS_CHANGE, store, proof.stepUpToken()));
    stepUp.consume(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, store, proof.stepUpToken());
    assertStepUpRequired(() -> stepUp.consume(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, store, proof.stepUpToken()));

    logs.assertLogged(Severity.NOTICE, AUDIT, "stepUp.proof.issued identity=" + person.id());
    logs.assertLogged(Severity.NOTICE, AUDIT, "stepUp.proof.consumed identity=" + person.id());
    logs.assertLogged(Severity.WARNING, AUDIT, "stepUp.rejected identity=" + person.id() + " action=STORE_SETTINGS_CHANGE reason=mismatch");
    logs.assertLogged(Severity.WARNING, AUDIT, "stepUp.rejected identity=" + person.id() + " action=STORE_SETTINGS_CHANGE reason=consumed");
    logs.assertNotContains(proof.stepUpToken(), person.secret());
  }

  @Test
  void aProofConsumedByManyAtOnceSucceedsExactlyOnce() throws Exception {
    Person person = person(true);
    StepUpProof proof = stepUp.completeTotp(person.id(), StepUpAction.PAYMENT_REFUND, "pay_1", TotpTestCodes.code(person.secret(), 1));
    ExecutorService pool = Executors.newFixedThreadPool(4);
    CountDownLatch start = new CountDownLatch(1);
    try {
      List<Future<Boolean>> calls = new ArrayList<>();
      for (int i = 0; i < 4; i++) {
        calls.add(pool.submit(() -> {
          start.await();
          try {
            stepUp.consume(person.id(), StepUpAction.PAYMENT_REFUND, "pay_1", proof.stepUpToken());
            return true;
          } catch (ForbiddenException refused) {
            return false;
          }
        }));
      }
      start.countDown();
      int consumed = 0;
      for (Future<Boolean> call : calls) {
        consumed += call.get() ? 1 : 0;
      }
      assertThat(consumed).isEqualTo(1);
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  void anExpiredOrUnknownOrBlankProofIsRefused() {
    Person person = person(true);
    StepUpProof proof = stepUp.completeTotp(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, "s1", TotpTestCodes.code(person.secret(), 1));
    jdbc.update("UPDATE auth_step_up_proof SET created_at = now() - interval '10 minutes', expires_at = now() - interval '1 second' WHERE auth_identity_id = ?", person.id());

    assertStepUpRequired(() -> stepUp.consume(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, "s1", proof.stepUpToken()));
    assertStepUpRequired(() -> stepUp.consume(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, "s1", "not-a-proof"));
    assertStepUpRequired(() -> stepUp.consume(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, "s1", " "));
    assertStepUpRequired(() -> stepUp.consume(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, "s1", null));
    logs.assertLogged(Severity.WARNING, AUDIT, "stepUp.rejected identity=" + person.id() + " action=STORE_SETTINGS_CHANGE reason=expired");
    logs.assertNotContains("not-a-proof");
  }

  @Test
  void aWrongTotpCodeIs400AndNoFactorIs409() {
    Person person = person(true);
    assertThatThrownBy(() -> stepUp.completeTotp(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, "s1", "000000"))
        .isInstanceOf(BadRequestException.class);
    logs.assertLogged(Severity.WARNING, AUDIT, "stepUp.rejected identity=" + person.id() + " action=STORE_SETTINGS_CHANGE reason=invalidCode");
    assertThatThrownBy(() -> stepUp.completeTotp(person(false).id(), StepUpAction.STORE_SETTINGS_CHANGE, "s1", "123456"))
        .isInstanceOf(ConflictException.class);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_step_up_proof WHERE auth_identity_id = ?", Integer.class, person.id())).isZero();
  }

  @Test
  void aPhoneStepUpGoesThroughTheOtpEngineAndBindsActionAndTarget() {
    Person person = person(false);
    String phone = phone();
    verifyPhone(person.id(), phone);

    StepUpOtpRequest request = stepUp.requestOtp(person.id(), StepUpAction.PLATFORM_ROLE_CHANGE, "role_1:user_1");
    assertThat(request.maskedPhone()).doesNotContain(phone).startsWith("+84").endsWith(phone.substring(phone.length() - 3));
    StepUpProof proof = stepUp.completeOtp(person.id(), request.challengeId(), sink.lastCode(phone));

    assertThat(proof.method()).isEqualTo(StepUpMethod.PHONE_OTP);
    assertThat(proof.action()).isEqualTo(StepUpAction.PLATFORM_ROLE_CHANGE);
    assertThat(proof.targetRef()).isEqualTo("role_1:user_1");
    assertThat(jdbc.queryForObject("SELECT otp_challenge_id FROM auth_step_up_proof WHERE auth_identity_id = ?", String.class, person.id()))
        .isEqualTo(request.challengeId());
    stepUp.consume(person.id(), StepUpAction.PLATFORM_ROLE_CHANGE, "role_1:user_1", proof.stepUpToken());
    logs.assertNotContains(phone, sink.lastCode(phone), proof.stepUpToken());
  }

  @Test
  void aPhoneStepUpNeedsAVerifiedPhoneAndFailsIfItChangedMeanwhile() {
    Person none = person(false);
    assertThatThrownBy(() -> stepUp.requestOtp(none.id(), StepUpAction.STORE_SETTINGS_CHANGE, "s1")).isInstanceOf(ConflictException.class);

    Person person = person(false);
    String phone = phone();
    verifyPhone(person.id(), phone);
    StepUpOtpRequest request = stepUp.requestOtp(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, "s1");
    jdbc.update("UPDATE auth_verification SET deleted_at = now() WHERE auth_identity_id = ?", person.id());
    assertThatThrownBy(() -> stepUp.completeOtp(person.id(), request.challengeId(), sink.lastCode(phone))).isInstanceOf(ConflictException.class);
  }

  @Test
  void anAccountPhoneTargetMustBeE164AndAnEmptyTargetIsRejected() {
    Person person = person(true);
    assertThatThrownBy(() -> stepUp.completeTotp(person.id(), StepUpAction.ACCOUNT_PHONE_CHANGE, "0912345678", TotpTestCodes.code(person.secret(), 1)))
        .isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> stepUp.completeTotp(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, " ", "123456"))
        .isInstanceOf(BadRequestException.class);
    assertThat(ApiException.class).isAssignableFrom(ForbiddenException.class);
  }
}
