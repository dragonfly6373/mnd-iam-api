package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.mock.env.MockEnvironment;

/** ADR-007: the SMTP adapter needs a sender address, and the development sink is refused with prod. */
class EmailDeliveryConfigurationTest {

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Test
  void aHostWithoutASenderAddressStopsStartup() {
    assertThatThrownBy(() -> new EmailDeliveryConfiguration().smtpEmailDelivery("smtp.example.test", 587, "", "", true, "",
        Duration.ofMinutes(10))).isInstanceOf(IllegalStateException.class).hasMessageContaining("IAM_VERIFICATION_FROM");
    logs.assertLogged(Severity.ERROR, EmailDeliveryConfiguration.class.getName(), "mfa.email.startup.failed reason=missingFrom");
  }

  @Test
  void aHostAndASenderBuildTheSmtpAdapterWithoutLoggingCredentials() {
    EmailDelivery delivery = new EmailDeliveryConfiguration().smtpEmailDelivery("smtp.example.test", 587, "user",
        "s3cret-password", true, "no-reply@example.test", Duration.ofMinutes(10));
    assertThat(delivery.adapter()).isEqualTo("smtp");
    logs.assertNotContains("s3cret-password", "smtp.example.test");
  }

  @Test
  void theDevelopmentSinkIsRefusedWithProd() {
    MockEnvironment prod = new MockEnvironment();
    prod.setActiveProfiles("prod");
    assertThatThrownBy(() -> new DevEmailSink(prod)).isInstanceOf(IllegalStateException.class);
    assertThat(new DevEmailSink(new MockEnvironment()).adapter()).isEqualTo("dev_sink");
  }
}
