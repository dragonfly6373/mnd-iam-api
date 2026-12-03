package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.api.ApiErrorCode;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import com.mnd.iam.domain.mfa.dto.StepUpProof;
import com.mnd.iam.domain.mfa.dto.TotpEnrollment;
import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** E04-T06 (user decision 2026-12-03, Q18): self-service and administrative MFA reset on PostgreSQL. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest
@Import(PostgresTestConfiguration.class)
class MfaResetPostgresTest {

  private static final String AUDIT = "audit.mfa.factor";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired MfaResetContract reset;
  @Autowired StepUpContract stepUp;
  @Autowired TotpContract totp;
  @Autowired DevOtpSink sink;
  @Autowired IdentityResolutionContract identities;
  @Autowired JdbcTemplate jdbc;

  private record Person(String id, String secret) {}

  private Person person(boolean withFactor) {
    String id = identities.provisionFederatedIdentity("stub", "s-" + UUID.randomUUID(), IdentityProvenance.signIn("x"))
        .authIdentityId();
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

  private String verifyPhone(String identity) {
    String phone = phone();
    jdbc.update("INSERT INTO auth_verification (id, auth_identity_id, entity_id, entity_type, code_provider, verified_at, requested_at) "
        + "VALUES (?, ?, ?, 'phone', 'zalo', now(), now())", "v-" + UUID.randomUUID(), identity, phone);
    return phone;
  }

  /** A staff identity with an enabled factor holding a role with the given permission. */
  private Person admin(PlatformPermission... permissions) {
    Person admin = person(true);
    jdbc.update("INSERT INTO \"user\" (id, email) VALUES (?, ?)", admin.id(), admin.id() + "@example.test");
    String role = "prole_" + UUID.randomUUID();
    jdbc.update("INSERT INTO platform_role (id, code, name) VALUES (?, ?, 'Test')", role, "test-" + role);
    for (PlatformPermission permission : permissions) {
      jdbc.update("INSERT INTO platform_role_permission (platform_role_id, permission) VALUES (?, ?)", role, permission.code());
    }
    jdbc.update("INSERT INTO platform_role_assignment (user_id, platform_role_id, created_by) VALUES (?, ?, 'test')", admin.id(), role);
    return admin;
  }

  private long activeFactors(String identity) {
    return jdbc.queryForObject("SELECT count(*) FROM auth_mfa_factor WHERE auth_identity_id = ? AND deleted_at IS NULL",
        Long.class, identity);
  }

  private void trustADevice(String identity) {
    jdbc.update("INSERT INTO auth_trusted_device (id, auth_identity_id, device_token_hash, verified_by, last_seen_at, trusted_until) "
        + "VALUES (?, ?, ?, 'PHONE_OTP', now(), now() + interval '30 days')", "d-" + UUID.randomUUID(), identity,
        "h-" + UUID.randomUUID());
  }

  private long activeDevices(String identity) {
    return jdbc.queryForObject("SELECT count(*) FROM auth_trusted_device WHERE auth_identity_id = ? AND revoked_at IS NULL "
        + "AND deleted_at IS NULL", Long.class, identity);
  }

  @Test
  void aPhoneCodeResetsTheFactorRevokesEverythingAndLeavesNoCodeInTheLogs() {
    Person person = person(true);
    String phone = verifyPhone(person.id());
    trustADevice(person.id());

    StepUpOtpRequest request = reset.requestSelfServiceCode(person.id());
    String code = sink.lastCode(phone);
    reset.completeSelfService(person.id(), request.challengeId(), code);

    assertThat(activeFactors(person.id())).isZero();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_mfa_recovery_code WHERE auth_identity_id = ? AND deleted_at IS NULL",
        Long.class, person.id())).isZero();
    assertThat(activeDevices(person.id())).isZero();
    assertThat(jdbc.queryForObject("SELECT reason FROM iam_token_revocation WHERE auth_identity_id = ?", String.class,
        person.id())).isEqualTo("MFA_CHANGED");
    logs.assertLogged(Severity.NOTICE, AUDIT, "mfa.reset.completed identity=" + person.id() + " path=selfService");
    logs.assertNotContains(phone, code, person.secret());
    // The code is single use, and the person can enroll again.
    assertThatThrownBy(() -> reset.completeSelfService(person.id(), request.challengeId(), code)).isNotNull();
    assertThat(totp.enroll(person.id()).factorId()).isNotBlank();
  }

  @Test
  void selfServiceNeedsAnEnabledFactorAndAVerifiedPhone() {
    Person noFactor = person(false);
    verifyPhone(noFactor.id());
    assertThatThrownBy(() -> reset.requestSelfServiceCode(noFactor.id())).isInstanceOf(ConflictException.class);
    Person noPhone = person(true);
    assertThatThrownBy(() -> reset.requestSelfServiceCode(noPhone.id())).isInstanceOf(ConflictException.class);
    assertThat(activeFactors(noPhone.id())).isEqualTo(1);
  }

  @Test
  void aWrongCodeResetsNothing() {
    Person person = person(true);
    String phone = verifyPhone(person.id());
    StepUpOtpRequest request = reset.requestSelfServiceCode(person.id());
    String wrong = sink.lastCode(phone).equals("000000") ? "111111" : "000000";
    assertThatThrownBy(() -> reset.completeSelfService(person.id(), request.challengeId(), wrong)).isNotNull();
    assertThat(activeFactors(person.id())).isEqualTo(1);
  }

  @Test
  void aResetChallengeIsNeverAStepUpProof() {
    Person person = person(true);
    String phone = verifyPhone(person.id());
    StepUpOtpRequest resetChallenge = reset.requestSelfServiceCode(person.id());
    String resetCode = sink.lastCode(phone);
    assertThatThrownBy(() -> stepUp.completeOtp(person.id(), resetChallenge.challengeId(), resetCode))
        .isInstanceOfSatisfying(ForbiddenException.class, e -> assertThat(e.getCode()).isEqualTo(ApiErrorCode.STEP_UP_REQUIRED));
    assertThat(activeFactors(person.id())).isEqualTo(1);
  }

  @Test
  void aStepUpChallengeNeverResets() {
    Person person = person(true);
    String phone = verifyPhone(person.id());
    StepUpOtpRequest stepUpChallenge = stepUp.requestOtp(person.id(), StepUpAction.STORE_SETTINGS_CHANGE, "store_x");
    String stepUpCode = sink.lastCode(phone);
    assertThatThrownBy(() -> reset.completeSelfService(person.id(), stepUpChallenge.challengeId(), stepUpCode))
        .isInstanceOf(ForbiddenException.class);
    assertThat(activeFactors(person.id())).isEqualTo(1);
  }

  @Test
  void anAdminWithThePermissionAndAProofResetsAnotherPersonAndEverythingIsRevoked() {
    Person admin = admin(PlatformPermission.PLATFORM_IAM_MFA_RESET);
    Person target = person(true);
    trustADevice(target.id());
    StepUpProof proof = stepUp.completeTotp(admin.id(), StepUpAction.PLATFORM_ROLE_CHANGE,
        MfaResetContract.adminStepUpTarget(target.id()), TotpTestCodes.code(admin.secret(), 1));

    reset.adminReset(admin.id(), target.id(), proof.stepUpToken());

    assertThat(activeFactors(target.id())).isZero();
    assertThat(activeDevices(target.id())).isZero();
    assertThat(jdbc.queryForObject("SELECT reason FROM iam_token_revocation WHERE auth_identity_id = ?", String.class,
        target.id())).isEqualTo("ADMIN_ACTION");
    assertThat(activeFactors(admin.id())).isEqualTo(1);
    logs.assertLogged(Severity.NOTICE, AUDIT, "mfa.reset.completed identity=" + target.id() + " path=admin actor=" + admin.id());
    logs.assertNotContains(proof.stepUpToken(), target.secret());
    // The proof was single use.
    assertThatThrownBy(() -> reset.adminReset(admin.id(), person(true).id(), proof.stepUpToken()))
        .isInstanceOf(ForbiddenException.class);
  }

  @Test
  void anAdminResetIsRefusedWithoutThePermissionTheProofOrForOneself() {
    Person withoutPermission = admin(PlatformPermission.PLATFORM_ROLES_GRANT);
    Person allowed = admin(PlatformPermission.PLATFORM_IAM_MFA_RESET);
    Person target = person(true);
    StepUpProof proof = stepUp.completeTotp(allowed.id(), StepUpAction.PLATFORM_ROLE_CHANGE,
        MfaResetContract.adminStepUpTarget(target.id()), TotpTestCodes.code(allowed.secret(), 1));

    assertThatThrownBy(() -> reset.adminReset(withoutPermission.id(), target.id(), proof.stepUpToken()))
        .isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> reset.adminReset(allowed.id(), target.id(), null))
        .isInstanceOfSatisfying(ForbiddenException.class, e -> assertThat(e.getCode()).isEqualTo(ApiErrorCode.STEP_UP_REQUIRED));
    assertThatThrownBy(() -> reset.adminReset(allowed.id(), allowed.id(), proof.stepUpToken())).isInstanceOf(ConflictException.class);
    assertThatThrownBy(() -> reset.adminReset(allowed.id(), person(false).id(), proof.stepUpToken()))
        .isInstanceOf(ConflictException.class);
    // A proof for another target does not reset this one; nothing was consumed by the refusals above.
    assertThat(activeFactors(target.id())).isEqualTo(1);
    reset.adminReset(allowed.id(), target.id(), proof.stepUpToken());
    assertThat(activeFactors(target.id())).isZero();
    logs.assertLogged(Severity.WARNING, AUDIT, "mfa.reset.rejected actor=" + withoutPermission.id() + " reason=missingPermission");
  }
}
