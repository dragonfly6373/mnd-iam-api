package com.mnd.iam.domain.sso.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

/** E03-T01 OD5-A: the issuer check that runs before the authorization server is built. */
class IssuerVerifierTest {

  private static final String LOGGER = IssuerVerifier.class.getName();

  @RegisterExtension final LogCapture logs = new LogCapture();

  @ParameterizedTest
  @ValueSource(strings = {"http://localhost:8081", "https://iam.example.com", "https://example.com/iam",
      "http://127.0.0.1:8081"})
  void acceptsCanonicalIssuersOutsideProd(String issuer) {
    assertThat(IssuerVerifier.verify(issuer, false)).isEqualTo(issuer);
    logs.assertLogged(Severity.INFO, LOGGER, "sso.issuer.configured issuer=" + issuer + " prod=false");
    logs.assertNothingAtOrAbove(Severity.WARNING, LOGGER);
  }

  @ParameterizedTest
  @ValueSource(strings = {"https://iam.example.com", "https://iam.example.com:8443/tenant"})
  void acceptsHttpsPublicHostsInProd(String issuer) {
    assertThat(IssuerVerifier.verify(issuer, true)).isEqualTo(issuer);
  }

  @ParameterizedTest
  @NullAndEmptySource
  @ValueSource(strings = {"   "})
  void failsWhenUnset(String issuer) {
    assertFails(issuer, false, "IAM_ISSUER_URI (iam.sso.issuer) is not set");
  }

  @ParameterizedTest
  @ValueSource(strings = {"iam.example.com", "/iam", "ftp://iam.example.com", "urn:iam:example"})
  void failsWhenNotAnAbsoluteHttpUri(String issuer) {
    assertFails(issuer, false, "issuer '" + issuer + "' must be an absolute http or https URI");
  }

  @Test
  void failsOnQueryFragmentTrailingSlashAndUserInfo() {
    assertFails("https://iam.example.com?tenant=a", false, "issuer 'https://iam.example.com?tenant=a' must not contain a query");
    assertFails("https://iam.example.com#top", false, "issuer 'https://iam.example.com#top' must not contain a fragment");
    assertFails("https://iam.example.com/", false, "issuer 'https://iam.example.com/' must not end with '/'");
    assertFails("https://admin@iam.example.com", false, "issuer 'https://admin@iam.example.com' must not contain user info");
  }

  @Test
  void failsOnAnInvalidUri() {
    assertFails("https://iam example.com", false, "issuer 'https://iam example.com' is not a valid URI");
  }

  @Test
  void prodRequiresHttps() {
    assertFails("http://iam.example.com", true, "issuer 'http://iam.example.com' must use https with the prod profile");
  }

  @ParameterizedTest
  @ValueSource(strings = {"https://localhost", "https://LOCALHOST:8443", "https://app.localhost", "https://127.0.0.1",
      "https://127.10.0.1:8081", "https://[::1]", "https://0.0.0.0"})
  void prodRefusesLocalHosts(String issuer) {
    assertFails(issuer, true,
        "issuer '" + issuer + "' must not be a loopback or local host with the prod profile");
  }

  @Test
  void eachProblemIsLoggedThenOneCriticalLine() {
    assertThatThrownBy(() -> IssuerVerifier.verify("http://localhost/", true)).isInstanceOf(IllegalStateException.class);
    logs.assertLogged(Severity.ERROR, LOGGER, "sso.startup.problem detail=\"issuer 'http://localhost/' must not end with '/'\"");
    logs.assertLogged(Severity.ERROR, LOGGER, "sso.startup.problem detail=\"issuer 'http://localhost/' must use https");
    logs.assertLogged(Severity.ERROR, LOGGER, "sso.startup.problem detail=\"issuer 'http://localhost/' must not be a loopback");
    logs.assertLogged(Severity.CRITICAL, LOGGER, "sso.startup.failed problems=3 reason=invalidIssuer action=fixAndRestart");
  }

  private void assertFails(String issuer, boolean prod, String problem) {
    assertThatThrownBy(() -> IssuerVerifier.verify(issuer, prod))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining(problem);
    logs.assertLogged(Severity.ERROR, LOGGER, "sso.startup.problem detail=\"" + problem);
    logs.assertLogged(Severity.CRITICAL, LOGGER, "sso.startup.failed");
  }
}
