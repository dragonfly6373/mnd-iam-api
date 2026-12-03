package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.mfa.dto.DeviceCheck;
import com.mnd.iam.domain.mfa.dto.IssuedDevice;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import com.mnd.iam.domain.mfa.dto.TrustedDeviceView;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** E04-T04: trusted devices on PostgreSQL: the check, the phone challenge, trust and its sliding, the cap, management. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(properties = "spring.datasource.hikari.maximum-pool-size=8")
@Import(PostgresTestConfiguration.class)
class TrustedDevicePostgresTest {

  private static final String AUDIT = "audit.mfa.trusted_device";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired TrustedDeviceContract devices;
  @Autowired DevOtpSink sink;
  @Autowired IdentityResolutionContract identities;
  @Autowired JdbcTemplate jdbc;

  private String identity() {
    return identities.provisionFederatedIdentity("stub", "s-" + UUID.randomUUID(), IdentityProvenance.signIn("x")).authIdentityId();
  }

  private String withPhone(String identity) {
    String phone = "+849" + String.format("%08d", Math.abs(UUID.randomUUID().getMostSignificantBits()) % 100_000_000);
    jdbc.update("INSERT INTO auth_verification (id, auth_identity_id, entity_id, entity_type, code_provider, verified_at, requested_at) "
        + "VALUES (?, ?, ?, 'phone', 'zalo_zns', now(), now())", "v-" + UUID.randomUUID(), identity, phone);
    return phone;
  }

  private IssuedDevice trustByPhone(String identity, String phone) {
    StepUpOtpRequest sent = devices.requestChallenge(identity);
    return devices.completeChallenge(identity, sent.challengeId(), sink.lastCode(phone), "agent", true).orElseThrow();
  }

  /** A device row as an older copy of the data (or the former behavior) would have left it: unverified, token known. */
  private String legacyUnverifiedDevice(String identity) {
    return seedDevice(identity, "UNVERIFIED_LOGIN");
  }

  private String seedDevice(String identity, String verifiedBy) {
    String token = "seed-" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_trusted_device (id, auth_identity_id, device_token_hash, verified_by, last_seen_at, trusted_until) "
        + "VALUES (?, ?, ?, ?, now(), now() + interval '30 days')", UUID.randomUUID().toString(), identity,
        StepUpService.hash(token), verifiedBy);
    return token;
  }

  private int deviceRows(String identity) {
    return jdbc.queryForObject("SELECT count(*) FROM auth_trusted_device WHERE auth_identity_id = ?", Integer.class, identity);
  }

  @Test
  void withoutAPhoneNothingIsCheckedAndNoDeviceIsEverRegistered() {
    String id = identity();

    assertThat(devices.check(id, null, "Mozilla/5.0").outcome()).isEqualTo(DeviceCheck.Outcome.NO_CHECK_POSSIBLE);
    assertThat(devices.check(id, "garbage", null).outcome()).isEqualTo(DeviceCheck.Outcome.NO_CHECK_POSSIBLE);

    assertThat(deviceRows(id)).isZero();
  }

  @Test
  void aTokenOfAnotherIdentityIsNotTrusted() {
    String owner = identity();
    String other = identity();
    String phone = withPhone(owner);
    String token = trustByPhone(owner, phone).deviceToken();
    withPhone(other);

    assertThat(devices.check(owner, token, null).outcome()).isEqualTo(DeviceCheck.Outcome.TRUSTED);
    assertThat(devices.check(other, token, null).outcome()).isEqualTo(DeviceCheck.Outcome.CHALLENGE_REQUIRED);
  }

  @Test
  void aPassedCodeWithoutTheExplicitChoiceTrustsNothing() {
    String id = identity();
    String phone = withPhone(id);
    StepUpOtpRequest sent = devices.requestChallenge(id);

    assertThat(devices.completeChallenge(id, sent.challengeId(), sink.lastCode(phone), "agent", false)).isEmpty();

    assertThat(deviceRows(id)).isZero();
    assertThat(devices.check(id, null, null).outcome()).isEqualTo(DeviceCheck.Outcome.CHALLENGE_REQUIRED);
    logs.assertLogged(Severity.NOTICE, AUDIT, "device.challenge.passedNotTrusted identity=" + id);
  }

  @Test
  void withAVerifiedPhoneOnlyADeviceThatPassedACodeIsTrusted() {
    String id = identity();
    String earlier = legacyUnverifiedDevice(id);
    String phone = withPhone(id);

    assertThat(devices.check(id, earlier, null).outcome()).isEqualTo(DeviceCheck.Outcome.CHALLENGE_REQUIRED);
    assertThat(devices.check(id, null, null).outcome()).isEqualTo(DeviceCheck.Outcome.CHALLENGE_REQUIRED);

    IssuedDevice trusted = trustByPhone(id, phone);

    assertThat(devices.check(id, trusted.deviceToken(), null).outcome()).isEqualTo(DeviceCheck.Outcome.TRUSTED);
    assertThat(jdbc.queryForObject("SELECT verified_by FROM auth_trusted_device WHERE id = ?", String.class, trusted.deviceId()))
        .isEqualTo("PHONE_OTP");
    logs.assertLogged(Severity.NOTICE, AUDIT, "device.registered identity=" + id);
    logs.assertNotContains(trusted.deviceToken(), sink.lastCode(phone), phone);
  }

  @Test
  void aWrongOrUnavailableChallengeIssuesNothing() {
    String noPhone = identity();
    assertThatThrownBy(() -> devices.requestChallenge(noPhone)).isInstanceOf(ConflictException.class);

    String id = identity();
    String phone = withPhone(id);
    StepUpOtpRequest sent = devices.requestChallenge(id);
    String code = sink.lastCode(phone);
    String wrong = code.equals("000000") ? "111111" : "000000";
    assertThatThrownBy(() -> devices.completeChallenge(id, sent.challengeId(), wrong, null, true)).isInstanceOf(BadRequestException.class);
    // The phone changes before the right code arrives.
    jdbc.update("UPDATE auth_verification SET deleted_at = now() WHERE auth_identity_id = ?", id);
    withPhone(id);
    assertThatThrownBy(() -> devices.completeChallenge(id, sent.challengeId(), code, null, true)).isInstanceOf(ConflictException.class);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_trusted_device WHERE auth_identity_id = ?", Integer.class, id)).isZero();
  }

  @Test
  void expiredAndRevokedDevicesAreNotTrustedAndTrustSlidesOnUse() {
    String id = identity();
    String phone = withPhone(id);
    IssuedDevice device = trustByPhone(id, phone);

    jdbc.update("UPDATE auth_trusted_device SET last_seen_at = now() - interval '1 day', trusted_until = now() + interval '1 day' WHERE id = ?",
        device.deviceId());
    assertThat(devices.check(id, device.deviceToken(), null).outcome()).isEqualTo(DeviceCheck.Outcome.TRUSTED);
    assertThat(jdbc.queryForObject("SELECT trusted_until > now() + interval '29 days' FROM auth_trusted_device WHERE id = ?",
        Boolean.class, device.deviceId())).isTrue();

    jdbc.update("UPDATE auth_trusted_device SET trusted_until = now() - interval '1 second' WHERE id = ?", device.deviceId());
    assertThat(devices.check(id, device.deviceToken(), null).outcome()).isEqualTo(DeviceCheck.Outcome.CHALLENGE_REQUIRED);

    jdbc.update("UPDATE auth_trusted_device SET trusted_until = now() + interval '1 day', revoked_at = now() WHERE id = ?",
        device.deviceId());
    assertThat(devices.check(id, device.deviceToken(), null).outcome()).isEqualTo(DeviceCheck.Outcome.CHALLENGE_REQUIRED);
  }

  @Test
  void anIdentityKeepsAtMostTwentyActiveDevicesAndTheLeastRecentlySeenIsRevoked() {
    String id = identity();
    String phone = withPhone(id);
    String first = seedDevice(id, "PHONE_OTP");
    jdbc.update("UPDATE auth_trusted_device SET last_seen_at = now() - interval '1 day' WHERE auth_identity_id = ?", id);
    for (int i = 0; i < 19; i++) {
      seedDevice(id, "PHONE_OTP");
    }
    trustByPhone(id, phone);

    assertThat(devices.list(id)).hasSize(20);
    assertThat(devices.check(id, first, null).outcome()).isEqualTo(DeviceCheck.Outcome.CHALLENGE_REQUIRED);
  }

  @Test
  void ownersListAndRevokeTheirOwnDevicesOnly() {
    String id = identity();
    String other = identity();
    String phone = withPhone(id);
    StepUpOtpRequest sent = devices.requestChallenge(id);
    devices.completeChallenge(id, sent.challengeId(), sink.lastCode(phone), "Agent/1", true);
    List<TrustedDeviceView> mine = devices.list(id);
    assertThat(mine).hasSize(1);
    assertThat(mine.get(0).userAgent()).isEqualTo("Agent/1");
    assertThat(mine.get(0).toString()).doesNotContain("hash");

    assertThatThrownBy(() -> devices.revoke(other, mine.get(0).id())).isInstanceOf(ResourceNotFoundException.class);
    devices.revoke(id, mine.get(0).id());
    assertThat(devices.list(id)).isEmpty();
    assertThatThrownBy(() -> devices.revoke(id, mine.get(0).id())).isInstanceOf(ResourceNotFoundException.class);
    logs.assertLogged(Severity.NOTICE, AUDIT, "device.revoked identity=" + id);

    seedDevice(id, "PHONE_OTP");
    seedDevice(id, "PHONE_OTP");
    assertThat(devices.revokeAll(id, "test")).isEqualTo(2);
    logs.assertLogged(Severity.NOTICE, AUDIT, "trustedDevice.revokedAll identity=" + id + " reason=test count=2");
  }
}
