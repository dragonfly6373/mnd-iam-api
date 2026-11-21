package com.mnd.iam.domain.sso.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** E03-T02 OD2-A: rotation timing and its startup check. */
class SigningKeySettingsTest {

  private static final String LOGGER = SigningKeySettings.class.getName();

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Test
  void theDefaultsAreAccepted() {
    SigningKeySettings settings = SigningKeySettings.verify("P90D", "PT24H", "PT24H");
    assertThat(settings.rotationInterval()).isEqualTo(Duration.ofDays(90));
    assertThat(settings.publishAhead()).isEqualTo(Duration.ofHours(24));
    assertThat(settings.retiredRetention()).isEqualTo(Duration.ofHours(24));
    assertThat(settings.cacheRefresh()).isEqualTo(Duration.ofMinutes(1));
    assertThat(settings.alertInterval()).isEqualTo(Duration.ofMinutes(1));
    logs.assertLogged(Severity.INFO, LOGGER, "sso.signing_keys.settings rotationInterval=PT2160H");
  }

  @Test
  void theSmallestAllowedValuesAreAccepted() {
    SigningKeySettings settings = SigningKeySettings.verify("PT1H1S", "PT1H", "PT31M");
    assertThat(settings.retiredRetention()).isEqualTo(Duration.ofMinutes(31));
  }

  @ParameterizedTest
  @CsvSource(delimiter = '|', value = {
      "P90D  | PT24H | PT30M  | retired-retention is PT30M; at least PT31M",
      "P90D  | PT59M | PT24H  | publish-ahead is PT59M; at least PT1H",
      "PT24H | PT24H | PT24H  | rotation-interval (PT24H) must be longer than",
      "90d   | PT24H | PT24H  | rotation-interval is not an ISO-8601 duration",
      "P90D  | -PT1H | PT24H  | publish-ahead must be positive",
      "P90D  | PT24H | ' '    | retired-retention is not set"})
  void startupFailsOnTimingOutsideTheRules(String rotation, String ahead, String retention, String problem) {
    assertThatThrownBy(() -> SigningKeySettings.verify(rotation, ahead, retention))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining(problem);
    logs.assertLogged(Severity.ERROR, LOGGER, "sso.startup.problem detail=\"iam.sso.signing-keys.");
    logs.assertLogged(Severity.CRITICAL, LOGGER, "sso.startup.failed problems=1 reason=invalidSigningKeySettings");
  }
}
