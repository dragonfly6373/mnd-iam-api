package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.env.MockEnvironment;

/** E04-T02: the development sink is refused with the prod profile and never logs a code. */
class DevOtpSinkTest {

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Test
  void startupFailsWithTheProdProfile() {
    MockEnvironment prod = new MockEnvironment();
    prod.setActiveProfiles("prod");

    assertThatThrownBy(() -> new DevOtpSink(prod)).isInstanceOf(IllegalStateException.class).hasMessageContaining("prod");
    logs.assertLogged(Severity.ERROR, DevOtpSink.class.getName(), "otp.startup.failed reason=devSinkWithProd");
  }

  @Test
  void aCodeIsKeptInMemoryAndInTheOptionalFileAndNeverLogged(@TempDir Path dir) throws Exception {
    Path file = dir.resolve("otp.txt");
    MockEnvironment dev = new MockEnvironment().withProperty("iam.otp.dev-sink.path", file.toString());
    DevOtpSink sink = new DevOtpSink(dev);

    String id = sink.send("+84912345678", "493817", "ch-1");

    assertThat(id).isEqualTo("dev-ch-1");
    assertThat(sink.lastCode("+84912345678")).isEqualTo("493817");
    assertThat(Files.readString(file)).contains("493817").contains("ch-1");
    logs.assertNotContains("493817", "+84912345678");
  }

  @Test
  void anUnwritableFileIsAFailedDelivery() {
    MockEnvironment dev = new MockEnvironment().withProperty("iam.otp.dev-sink.path", "/proc/no/such/dir/otp.txt");

    assertThatThrownBy(() -> new DevOtpSink(dev).send("+84912345678", "493817", "ch-2"))
        .isInstanceOf(OtpDeliveryUnavailableException.class);
  }
}
