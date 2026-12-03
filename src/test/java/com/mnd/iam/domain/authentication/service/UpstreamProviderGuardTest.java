package com.mnd.iam.domain.authentication.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;

/** ADR-002 D4: the prod profile refuses a mock or local upstream. */
class UpstreamProviderGuardTest {

  private static final String LOGGER = UpstreamProviderGuard.class.getName();

  @RegisterExtension final LogCapture logs = new LogCapture();

  private static ClientRegistration registration(String id, String base) {
    return ClientRegistration.withRegistrationId(id)
        .clientId("c").clientSecret("s")
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .redirectUri("https://iam.example.com/login/oauth2/code/" + id)
        .authorizationUri(base + "/authorize").tokenUri(base + "/token").jwkSetUri(base + "/jwks")
        .scope("openid").build();
  }

  @Test
  void aPublicUpstreamPassesWithProd() {
    assertThatCode(() -> UpstreamProviderGuard.verify(
        List.of(registration("google", "https://accounts.google.com/o/oauth2")), true)).doesNotThrowAnyException();
  }

  @Test
  void aConfidentialUpstreamWithoutASecretIsRefusedWithProdAndNamesOnlyTheProperty() {
    ClientRegistration noSecret = ClientRegistration.withRegistrationId("corp")
        .clientId("c").authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .redirectUri("https://iam.example.com/login/oauth2/code/corp")
        .authorizationUri("https://idp.example.com/authorize").tokenUri("https://idp.example.com/token")
        .jwkSetUri("https://idp.example.com/jwks").scope("openid").build();

    assertThatThrownBy(() -> UpstreamProviderGuard.verify(List.of(noSecret), true))
        .hasMessageContaining("spring.security.oauth2.client.registration.corp.client-secret");
    assertThatCode(() -> UpstreamProviderGuard.verify(List.of(noSecret), false)).doesNotThrowAnyException();
  }

  @Test
  void anythingPassesOutsideProd() {
    assertThatCode(() -> UpstreamProviderGuard.verify(
        List.of(registration("mock", "http://localhost:8082")), false)).doesNotThrowAnyException();
  }

  @Test
  void aProviderNamedMockIsRefusedWithProd() {
    assertThatThrownBy(() -> UpstreamProviderGuard.verify(
        List.of(registration("mock", "https://idp.example.com")), true))
        .hasMessageContaining("Upstream provider configuration is invalid").hasMessageContaining("'mock'");
    logs.assertLogged(Severity.CRITICAL, LOGGER, "auth.startup.failed problems=1 reason=invalidUpstreamProvider");
  }

  @ParameterizedTest
  @ValueSource(strings = {"http://localhost:8082", "http://127.0.0.1:8082", "http://10.1.2.3", "http://192.168.0.5",
      "http://172.16.0.1", "http://169.254.1.1", "http://[::1]:8080", "http://[fd00::1]", "http://idp.localhost",
      "http://keycloak.internal", "http://idp.local"})
  void aLocalOrPrivateUpstreamIsRefusedWithProd(String base) {
    assertThatThrownBy(() -> UpstreamProviderGuard.verify(List.of(registration("corp", base)), true))
        .hasMessageContaining("loopback or private");
    logs.assertLogged(Severity.ERROR, LOGGER, "auth.startup.problem detail=");
  }

  @ParameterizedTest
  @ValueSource(strings = {"https://accounts.google.com", "https://appleid.apple.com", "https://8.8.8.8",
      "https://172.32.0.1"})
  void publicHostsAreNotLocal(String uri) {
    assertThat(UpstreamProviderGuard.isLocal(uri)).isFalse();
  }
}
