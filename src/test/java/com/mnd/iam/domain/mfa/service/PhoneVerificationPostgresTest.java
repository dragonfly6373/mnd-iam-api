package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.api.ApiErrorCode;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.mfa.dto.PhoneKind;
import com.mnd.iam.domain.mfa.dto.PhoneVerificationRequest;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.dto.StepUpProof;
import com.mnd.iam.domain.mfa.dto.TotpEnrollment;
import com.mnd.iam.domain.mfa.dto.VerifiedPhone;
import com.mnd.iam.domain.sso.service.TokenRevocationContract;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** E04-T03: phone verification on PostgreSQL: account and contact phones, replacement with a proof, ownership, revocation. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(properties = "spring.datasource.hikari.maximum-pool-size=8")
@Import(PostgresTestConfiguration.class)
class PhoneVerificationPostgresTest {

  private static final String AUDIT = "audit.mfa.phone";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired PhoneVerificationContract phones;
  @Autowired StepUpContract stepUp;
  @Autowired TotpContract totp;
  @Autowired DevOtpSink sink;
  @Autowired IdentityResolutionContract identities;
  @Autowired TokenRevocationContract revocation;
  @Autowired JdbcTemplate jdbc;

  private String identity() {
    return identities.provisionFederatedIdentity("stub", "s-" + UUID.randomUUID(), IdentityProvenance.signIn("x")).authIdentityId();
  }

  private static String phone() {
    return "09" + String.format("%08d", Math.abs(UUID.randomUUID().getMostSignificantBits()) % 100_000_000);
  }

  private static String e164(String local) {
    return "+84" + local.substring(1);
  }

  private VerifiedPhone verify(String identity, String phone, PhoneKind kind) {
    PhoneVerificationRequest request = phones.request(identity, phone, kind, null);
    return phones.complete(identity, request.challengeId(), sink.lastCode(request.phoneNumber()));
  }

  @Test
  void anAccountPhoneIsVerifiedOnceAndLooksUpOnlyForItsOwner() {
    String id = identity();
    String local = phone();

    PhoneVerificationRequest request = phones.request(id, local, PhoneKind.ACCOUNT, null);
    assertThat(request.phoneNumber()).isEqualTo(e164(local));
    String code = sink.lastCode(request.phoneNumber());
    String wrong = code.equals("000000") ? "111111" : "000000";
    assertThatThrownBy(() -> phones.complete(id, request.challengeId(), wrong)).isInstanceOf(BadRequestException.class);
    VerifiedPhone verified = phones.complete(id, request.challengeId(), code);

    assertThat(verified.phoneNumber()).isEqualTo(e164(local));
    assertThat(verified.kind()).isEqualTo(PhoneKind.ACCOUNT);
    assertThat(phones.findVerified(id, local, PhoneKind.ACCOUNT)).contains(verified);
    assertThat(phones.findVerified(id, local, PhoneKind.CONTACT)).isEmpty();
    assertThat(phones.findVerified(identity(), local, PhoneKind.ACCOUNT)).isEmpty();
    assertThat(phones.findVerified(id, "not a phone", PhoneKind.ACCOUNT)).isEmpty();
    // The code is spent.
    assertThatThrownBy(() -> phones.complete(id, request.challengeId(), code)).isInstanceOf(ConflictException.class);
    // The same phone cannot be requested again as the account phone.
    assertThatThrownBy(() -> phones.request(id, local, PhoneKind.ACCOUNT, null)).isInstanceOf(ConflictException.class);

    logs.assertLogged(Severity.NOTICE, AUDIT, "phone.verified identity=" + id + " kind=ACCOUNT");
    logs.assertNotContains(code, local, e164(local));
  }

  @Test
  void anInvalidPhoneIsRefusedBeforeAnythingIsSent() {
    String id = identity();
    assertThatThrownBy(() -> phones.request(id, "+14155550100", PhoneKind.ACCOUNT, null)).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> phones.request(id, phone(), null, null)).isInstanceOf(BadRequestException.class);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_otp_challenge WHERE auth_identity_id = ?", Integer.class, id)).isZero();
  }

  @Test
  void replacingTheAccountPhoneNeedsAProofAndRevokesDevicesAndTokens() {
    String id = identity();
    String oldPhone = phone();
    verify(id, oldPhone, PhoneKind.ACCOUNT);
    TotpEnrollment enrollment = totp.enroll(id);
    totp.confirmEnrollment(id, enrollment.factorId(), TotpTestCodes.code(enrollment.secret(), 0));
    jdbc.update("INSERT INTO auth_trusted_device (id, auth_identity_id, device_token_hash, verified_by, last_seen_at, trusted_until) "
        + "VALUES (?, ?, ?, 'PHONE_OTP', now(), now() + interval '30 days')", "d-" + UUID.randomUUID(), id, "h-" + UUID.randomUUID());
    String newPhone = phone();

    assertStepUpRequired(() -> phones.request(id, newPhone, PhoneKind.ACCOUNT, null));
    StepUpProof proof = stepUp.completeTotp(id, StepUpAction.ACCOUNT_PHONE_CHANGE, e164(newPhone),
        TotpTestCodes.code(enrollment.secret(), 1));
    // A proof for another phone is refused and sends nothing.
    assertStepUpRequired(() -> phones.request(id, phone(), PhoneKind.ACCOUNT, proof.stepUpToken()));
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_otp_challenge WHERE auth_identity_id = ? AND phone_e164 <> ?",
        Integer.class, id, e164(oldPhone))).isZero();

    Instant before = Instant.now().minusSeconds(1);
    PhoneVerificationRequest request = phones.request(id, newPhone, PhoneKind.ACCOUNT, proof.stepUpToken());
    VerifiedPhone verified = phones.complete(id, request.challengeId(), sink.lastCode(request.phoneNumber()));

    assertThat(verified.phoneNumber()).isEqualTo(e164(newPhone));
    assertThat(phones.findVerified(id, oldPhone, PhoneKind.ACCOUNT)).isEmpty();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_verification WHERE auth_identity_id = ? AND entity_type = 'phone' "
        + "AND deleted_at IS NULL", Integer.class, id)).isEqualTo(1);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_trusted_device WHERE auth_identity_id = ? AND revoked_at IS NULL",
        Integer.class, id)).isZero();
    assertThat(revocation.isAccessTokenRevoked(id, before)).isTrue();
    assertStepUpRequired(() -> stepUp.consume(id, StepUpAction.ACCOUNT_PHONE_CHANGE, e164(newPhone), proof.stepUpToken()));
    logs.assertLogged(Severity.NOTICE, AUDIT, "phone.verified identity=" + id + " kind=ACCOUNT");
    logs.assertLogged(Severity.NOTICE, "audit.mfa.trusted_device", "trustedDevice.revokedAll identity=" + id);
    logs.assertNotContains(proof.stepUpToken(), enrollment.secret());
  }

  @Test
  void aProofIsKeptWhenTheSendIsRefused() {
    String id = identity();
    verify(id, phone(), PhoneKind.ACCOUNT);
    TotpEnrollment enrollment = totp.enroll(id);
    totp.confirmEnrollment(id, enrollment.factorId(), TotpTestCodes.code(enrollment.secret(), 0));
    String newPhone = phone();
    StepUpProof proof = stepUp.completeTotp(id, StepUpAction.ACCOUNT_PHONE_CHANGE, e164(newPhone),
        TotpTestCodes.code(enrollment.secret(), 1));
    // The identity has used one send; a second succeeds and a third inside five minutes is rate limited (429).
    phones.request(id, phone(), PhoneKind.CONTACT, null);
    assertThatThrownBy(() -> phones.request(id, newPhone, PhoneKind.ACCOUNT, proof.stepUpToken()))
        .isInstanceOf(com.mnd.iam.common.exception.TooManyRequestsException.class);
    stepUp.assertUsable(id, StepUpAction.ACCOUNT_PHONE_CHANGE, e164(newPhone), proof.stepUpToken());
  }

  @Test
  void aPhoneOwnedByAnotherIdentityIsRefusedOnlyAtCompletion() {
    String owner = identity();
    String other = identity();
    String local = phone();
    verify(owner, local, PhoneKind.ACCOUNT);

    PhoneVerificationRequest request = phones.request(other, local, PhoneKind.ACCOUNT, null);
    assertThatThrownBy(() -> phones.complete(other, request.challengeId(), sink.lastCode(request.phoneNumber())))
        .isInstanceOf(ConflictException.class);

    assertThat(phones.findVerified(other, local, PhoneKind.ACCOUNT)).isEmpty();
    assertThat(phones.findVerified(owner, local, PhoneKind.ACCOUNT)).isPresent();
    logs.assertLogged(Severity.WARNING, AUDIT, "phone.rejected identity=" + other + " reason=ownedByAnotherIdentity");
  }

  @Test
  void aContactPhoneMayBeSharedAndReverifiedWithoutADuplicate() {
    String first = identity();
    String second = identity();
    String local = phone();

    VerifiedPhone a = verify(first, local, PhoneKind.CONTACT);
    VerifiedPhone b = verify(second, local, PhoneKind.CONTACT);

    assertThat(a.kind()).isEqualTo(PhoneKind.CONTACT);
    assertThat(b.verificationId()).isNotEqualTo(a.verificationId());
    assertThat(phones.findVerified(first, local, PhoneKind.ACCOUNT)).isEmpty();
    // A new send for the same contact phone is a new challenge (60 s cooldown applies), so re-verify through the table.
    jdbc.update("UPDATE auth_otp_challenge SET created_at = now() - interval '1 hour' WHERE auth_identity_id = ?", first);
    VerifiedPhone again = verify(first, local, PhoneKind.CONTACT);
    assertThat(again.verificationId()).isEqualTo(a.verificationId());
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_verification WHERE auth_identity_id = ? AND entity_type = 'contact_phone' "
        + "AND deleted_at IS NULL", Integer.class, first)).isEqualTo(1);
  }

  @Test
  void aCodeRequestedBeforeAnotherPhoneWasVerifiedCannotReplaceIt() {
    String id = identity();
    String stale = phone();
    PhoneVerificationRequest early = phones.request(id, stale, PhoneKind.ACCOUNT, null);
    verify(id, phone(), PhoneKind.ACCOUNT);

    assertThatThrownBy(() -> phones.complete(id, early.challengeId(), sink.lastCode(early.phoneNumber())))
        .isInstanceOf(ConflictException.class);
    assertThat(phones.findVerified(id, stale, PhoneKind.ACCOUNT)).isEmpty();
  }

  private void assertStepUpRequired(Runnable call) {
    assertThatThrownBy(call::run).isInstanceOfSatisfying(ForbiddenException.class,
        e -> assertThat(e.getCode()).isEqualTo(ApiErrorCode.STEP_UP_REQUIRED));
  }
}
