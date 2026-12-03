package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.GoneException;
import com.mnd.iam.common.exception.TooManyRequestsException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.mfa.dto.EmailVerificationRequest;
import com.mnd.iam.domain.mfa.dto.VerifiedEmail;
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

/** E04-T03 email part (user decision 2026-12-03, Q19; ADR-007): codes, limits, expiry, single use, and the logs. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest
@Import(PostgresTestConfiguration.class)
class EmailVerificationPostgresTest {

  private static final String AUDIT = "audit.mfa.email";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired EmailVerificationContract emails;
  @Autowired DevEmailSink sink;
  @Autowired IdentityResolutionContract identities;
  @Autowired JdbcTemplate jdbc;

  private String identity() {
    return identities.provisionFederatedIdentity("stub", "s-" + UUID.randomUUID(), IdentityProvenance.signIn("x"))
        .authIdentityId();
  }

  private static String address() {
    return "Person." + UUID.randomUUID().toString().substring(0, 8) + "@Example.Test";
  }

  @Test
  void aCodeVerifiesTheAddressOnceAndLeavesNoCodeInTheLogsOrTheRow() {
    String identity = identity();
    String address = address();
    String normalized = address.toLowerCase();

    EmailVerificationRequest request = emails.request(identity, address);
    String code = sink.lastCode(normalized);
    VerifiedEmail verified = emails.complete(identity, request.verificationId(), code);

    assertThat(verified.email()).isEqualTo(normalized);
    assertThat(request.maskedEmail()).doesNotContain("erson").endsWith("@example.test");
    assertThat(jdbc.queryForObject("SELECT verified_at IS NOT NULL FROM auth_verification WHERE id = ?", Boolean.class,
        verified.verificationId())).isTrue();
    assertThat(jdbc.queryForObject("SELECT metadata::text FROM auth_verification WHERE id = ?", String.class,
        verified.verificationId())).doesNotContain("codeHmac").doesNotContain(code);
    logs.assertLogged(Severity.NOTICE, AUDIT, "email.verified identity=" + identity);
    logs.assertNotContains(code, normalized);
    assertThatThrownBy(() -> emails.complete(identity, request.verificationId(), code)).isInstanceOf(ConflictException.class);
    assertThatThrownBy(() -> emails.request(identity, address)).isInstanceOf(ConflictException.class);
  }

  @Test
  void fiveWrongCodesKillTheRequestEvenForTheRightCode() {
    String identity = identity();
    String address = address();
    EmailVerificationRequest request = emails.request(identity, address);
    String code = sink.lastCode(address.toLowerCase());
    String wrong = code.equals("000000") ? "111111" : "000000";
    for (int i = 0; i < 5; i++) {
      assertThatThrownBy(() -> emails.complete(identity, request.verificationId(), wrong)).isInstanceOf(BadRequestException.class);
    }
    assertThatThrownBy(() -> emails.complete(identity, request.verificationId(), code)).isInstanceOf(BadRequestException.class);
    logs.assertLogged(Severity.WARNING, AUDIT, "email.rejected identity=" + identity + " reason=wrongCode failures=5");
    logs.assertLogged(Severity.WARNING, AUDIT, "email.rejected identity=" + identity + " reason=attemptsExhausted");
  }

  @Test
  void anExpiredCodeIsGoneAndAnotherIdentityCannotUseTheVerification() {
    String identity = identity();
    String address = address();
    EmailVerificationRequest request = emails.request(identity, address);
    String code = sink.lastCode(address.toLowerCase());
    assertThatThrownBy(() -> emails.complete(identity(), request.verificationId(), code)).isInstanceOf(BadRequestException.class);

    jdbc.update("UPDATE auth_verification SET metadata = jsonb_set(metadata, '{expiresAt}', to_jsonb(?::text)) WHERE id = ?",
        java.time.OffsetDateTime.now().minusMinutes(1).toString(), request.verificationId());
    assertThatThrownBy(() -> emails.complete(identity, request.verificationId(), code)).isInstanceOf(GoneException.class);
  }

  @Test
  void aResendInsideTheIntervalIsRefusedAndAnInvalidAddressIsABadRequest() {
    String identity = identity();
    String address = address();
    emails.request(identity, address);
    assertThatThrownBy(() -> emails.request(identity, address)).isInstanceOf(TooManyRequestsException.class);
    for (String bad : new String[] {null, "", "no-at-sign", "a@b", "two words@example.test"}) {
      assertThatThrownBy(() -> emails.request(identity, bad)).isInstanceOf(BadRequestException.class);
    }
  }

  @Test
  void anIdentityCannotRequestMoreThanTenCodesADay() {
    String identity = identity();
    for (int i = 0; i < 10; i++) {
      jdbc.update("INSERT INTO auth_verification (id, auth_identity_id, entity_id, entity_type, code_provider, requested_at) "
          + "VALUES (?, ?, ?, 'email', 'dev_sink', now() - interval '2 hours')", "e-" + UUID.randomUUID(), identity,
          "old" + i + "@example.test");
    }
    assertThatThrownBy(() -> emails.request(identity, address())).isInstanceOf(TooManyRequestsException.class);
  }
}
