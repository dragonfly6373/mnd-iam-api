package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.mfa.dto.OtpPurpose;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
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

/**
 * E07-T06 (user decision 2026-12-04, item 1): the phone-OTP adapter that wants it receives the identity's VERIFIED email,
 * and only that: an unverified, deleted, or missing address passes nothing, and the address never reaches a log line.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(properties = "spring.datasource.hikari.maximum-pool-size=8")
@Import({PostgresTestConfiguration.class, OtpVerifiedEmailPostgresTest.Capturing.class})
class OtpVerifiedEmailPostgresTest {

  /** Stands for the notification adapter: wants the email, records what it is handed. */
  static final class CapturingDelivery implements PhoneOtpDelivery {
    final List<String> emails = new CopyOnWriteArrayList<>();
    final boolean wantsEmail;

    CapturingDelivery(boolean wantsEmail) {
      this.wantsEmail = wantsEmail;
    }

    @Override
    public String channel() {
      return "ZALO_ZNS";
    }

    @Override
    public String adapter() {
      return "capture";
    }

    @Override
    public boolean usesVerifiedEmail() {
      return wantsEmail;
    }

    @Override
    public String send(String phone, String code, String challengeId) {
      return "m-1";
    }

    @Override
    public String send(String phone, String code, String challengeId, String identityId, String verifiedEmail) {
      emails.add(verifiedEmail == null ? "<none>" : verifiedEmail);
      return "m-1";
    }
  }

  @TestConfiguration
  static class Capturing {
    @Bean
    @Primary
    CapturingDelivery capturingDelivery() {
      return new CapturingDelivery(true);
    }
  }

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired OtpChallengeContract otp;
  @Autowired CapturingDelivery delivery;
  @Autowired IdentityResolutionContract identities;
  @Autowired JdbcTemplate jdbc;

  private String identity() {
    return identities.provisionFederatedIdentity("stub", "s-" + UUID.randomUUID(), IdentityProvenance.signIn("x")).authIdentityId();
  }

  private static String phone() {
    return "+849" + String.format("%08d", Math.abs(UUID.randomUUID().getMostSignificantBits()) % 100_000_000);
  }

  private void email(String identity, String address, boolean verified, boolean deleted) {
    jdbc.update("INSERT INTO auth_verification (id, auth_identity_id, entity_id, entity_type, code_provider, verified_at, "
        + "requested_at, deleted_at) VALUES (?, ?, ?, 'email', 'smtp', "
        + (verified ? "now()" : "NULL") + ", now(), " + (deleted ? "now()" : "NULL") + ")",
        "v-" + UUID.randomUUID(), identity, address);
  }

  private String lastEmail() {
    return delivery.emails.get(delivery.emails.size() - 1);
  }

  @Test
  void aVerifiedEmailIsHandedToTheAdapterAndNeverLogged() {
    String identity = identity();
    String address = "verified-" + UUID.randomUUID() + "@example.test";
    email(identity, address, true, false);

    otp.issue(identity, OtpPurpose.PHONE_VERIFICATION, phone(), java.util.Map.of());

    assertThat(lastEmail()).isEqualTo(address);
    logs.assertNotContains(address);
  }

  @Test
  void anUnverifiedEmailIsNotHandedOver() {
    String identity = identity();
    String address = "pending-" + UUID.randomUUID() + "@example.test";
    email(identity, address, false, false);

    otp.issue(identity, OtpPurpose.PHONE_VERIFICATION, phone(), java.util.Map.of());

    assertThat(lastEmail()).isEqualTo("<none>");
    logs.assertNotContains(address);
  }

  @Test
  void aDeletedVerificationIsNotHandedOver() {
    String identity = identity();
    email(identity, "gone-" + UUID.randomUUID() + "@example.test", true, true);

    otp.issue(identity, OtpPurpose.PHONE_VERIFICATION, phone(), java.util.Map.of());

    assertThat(lastEmail()).isEqualTo("<none>");
  }

  @Test
  void noEmailMeansNoFallbackAddress() {
    otp.issue(identity(), OtpPurpose.PHONE_VERIFICATION, phone(), java.util.Map.of());

    assertThat(lastEmail()).isEqualTo("<none>");
  }

  @Test
  void theMostRecentVerifiedEmailWinsAndAnotherIdentitysEmailIsNeverUsed() {
    String identity = identity();
    String other = identity();
    email(other, "other-" + UUID.randomUUID() + "@example.test", true, false);
    String older = "old-" + UUID.randomUUID() + "@example.test";
    email(identity, older, true, false);
    jdbc.update("UPDATE auth_verification SET verified_at = verified_at - interval '1 day' WHERE entity_id = ?", older);
    String newer = "new-" + UUID.randomUUID() + "@example.test";
    email(identity, newer, true, false);

    otp.issue(identity, OtpPurpose.PHONE_VERIFICATION, phone(), java.util.Map.of());

    assertThat(lastEmail()).isEqualTo(newer);
  }

  @Test
  void onlyTheNotificationAdapterAsksForTheEmail() {
    CapturingDelivery plain = new CapturingDelivery(false);
    assertThat(plain.usesVerifiedEmail()).isFalse();
    assertThat(new NotificationPhoneOtpDelivery(null).usesVerifiedEmail()).isTrue();
  }
}
