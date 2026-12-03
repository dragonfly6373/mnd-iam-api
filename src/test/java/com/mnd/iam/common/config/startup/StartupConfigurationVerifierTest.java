package com.mnd.iam.common.config.startup;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.mock.env.MockEnvironment;

/** E06-T01: secrets are validated at startup, name the variable, and never print a value. */
class StartupConfigurationVerifierTest {

  private static final String LOGGER = "com.mnd.iam.common.config.startup.StartupConfigurationVerifier";
  private static final String GOOD = "0123456789abcdef0123456789abcdef";

  @RegisterExtension final LogCapture logs = new LogCapture();

  private static MockEnvironment complete() {
    return new MockEnvironment().withProperty("iam.mfa.encryption-secret", GOOD)
        .withProperty("iam.verification.code.hmac-secret", GOOD).withProperty("spring.datasource.password", "db-pass-1");
  }

  @Test
  void aCompleteConfigurationPasses() {
    assertThatCode(() -> StartupConfigurationVerifier.verify(complete(), true)).doesNotThrowAnyException();
    assertThatCode(() -> StartupConfigurationVerifier.verify(complete(), false)).doesNotThrowAnyException();
  }

  @Test
  void aShortSecretStopsStartupInEveryProfileAndNamesOnlyTheVariable() {
    String shortValue = "short-secret-value";
    MockEnvironment env = complete().withProperty("iam.mfa.encryption-secret", shortValue);

    for (boolean prod : new boolean[] {false, true}) {
      assertThatThrownBy(() -> StartupConfigurationVerifier.verify(env, prod))
          .isInstanceOf(IllegalStateException.class).hasMessageContaining("IAM_MFA_ENCRYPTION_SECRET")
          .hasMessageNotContaining(shortValue);
    }
    logs.assertLogged(Severity.ERROR, LOGGER, "config.startup.problem detail=\"IAM_MFA_ENCRYPTION_SECRET is shorter");
    logs.assertLogged(Severity.CRITICAL, LOGGER, "config.startup.failed problems=1");
    logs.assertNotContains(shortValue);
  }

  @Test
  void aMissingSecretStopsProdButOnlyWarnsElsewhere() {
    MockEnvironment env = complete().withProperty("iam.verification.code.hmac-secret", "");

    assertThatThrownBy(() -> StartupConfigurationVerifier.verify(env, true))
        .hasMessageContaining("IAM_VERIFICATION_CODE_HMAC_SECRET is not set");
    logs.assertLogged(Severity.ERROR, LOGGER, "config.startup.problem detail=\"IAM_VERIFICATION_CODE_HMAC_SECRET is not set");

    assertThatCode(() -> StartupConfigurationVerifier.verify(env, false)).doesNotThrowAnyException();
    logs.assertLogged(Severity.WARNING, LOGGER, "config.startup.degraded detail=\"IAM_VERIFICATION_CODE_HMAC_SECRET");
  }

  @Test
  void theDatabasePasswordIsRequiredOnlyWithProd() {
    MockEnvironment env = complete().withProperty("spring.datasource.password", "");

    assertThatThrownBy(() -> StartupConfigurationVerifier.verify(env, true)).hasMessageContaining("IAM_DB_PASSWORD");
    assertThatCode(() -> StartupConfigurationVerifier.verify(env, false)).doesNotThrowAnyException();
  }

  @Test
  void everyProblemIsReportedAtOnce() {
    MockEnvironment env = new MockEnvironment();

    assertThatThrownBy(() -> StartupConfigurationVerifier.verify(env, true)).satisfies(e -> assertThat(e.getMessage())
        .contains("IAM_MFA_ENCRYPTION_SECRET").contains("IAM_VERIFICATION_CODE_HMAC_SECRET").contains("IAM_DB_PASSWORD"));
    logs.assertLogged(Severity.CRITICAL, LOGGER, "config.startup.failed problems=3");
  }
}
