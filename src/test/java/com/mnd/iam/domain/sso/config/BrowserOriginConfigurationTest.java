package com.mnd.iam.domain.sso.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** E03-T04: the browser-origin allow-list is exact, and a bad value stops startup. */
class BrowserOriginConfigurationTest {

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Test
  void anEmptyListAllowsNoOrigin() {
    assertThat(BrowserOriginConfiguration.verify("")).isEmpty();
    assertThat(BrowserOriginConfiguration.verify(null)).isEmpty();
  }

  @Test
  void exactOriginsAreKept() {
    assertThat(BrowserOriginConfiguration.verify("https://admin.example.com, http://localhost:5173 ,"))
        .isEqualTo(List.of("https://admin.example.com", "http://localhost:5173"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"*", "https://*.example.com", "https://example.com/", "https://example.com/path",
      "example.com", "ftp://example.com", "https://u:p@example.com", "https://example.com?x=1"})
  void aBadOriginStopsStartup(String origin) {
    assertThatThrownBy(() -> BrowserOriginConfiguration.verify(origin))
        .hasMessageContaining("CORS origin configuration is invalid");
    logs.assertLogged(Severity.CRITICAL, BrowserOriginConfiguration.class.getName(),
        "sso.startup.failed problems=1 reason=invalidCorsOrigins");
  }
}
