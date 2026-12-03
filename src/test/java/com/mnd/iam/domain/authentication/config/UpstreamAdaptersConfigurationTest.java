package com.mnd.iam.domain.authentication.config;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import tools.jackson.databind.json.JsonMapper;

/** E03-T12/E03-T13 configuration: off unless configured, all-or-nothing per provider, merged with property registrations. */
class UpstreamAdaptersConfigurationTest {

  @RegisterExtension final LogCapture logs = new LogCapture();

  private final ApplicationContextRunner runner = new ApplicationContextRunner()
      .withBean(JsonMapper.class, JsonMapper::new)
      .withUserConfiguration(UpstreamAdaptersConfiguration.class);

  private static String appleKey() throws Exception {
    KeyPair pair = AppleClientSecretTest.ec("secp256r1");
    return AppleClientSecretTest.pem(pair).replace("\n", "\\n");
  }

  private static List<String> ids(ClientRegistrationRepository repository) {
    List<String> ids = new ArrayList<>();
    ((Iterable<?>) repository).forEach(item -> ids.add(((ClientRegistration) item).getRegistrationId()));
    return ids;
  }

  @Test
  void withNothingSetNoRepositoryIsProvided() {
    runner.run(context -> assertThat(context).hasSingleBean(UpstreamAdapters.class)
        .doesNotHaveBean(ClientRegistrationRepository.class));
  }

  @Test
  void appleAndZaloAreRegisteredNextToPropertyRegistrations() throws Exception {
    String key = appleKey();
    runner.withPropertyValues(
        "iam.upstream.apple.client-id=com.example.web", "iam.upstream.apple.team-id=TEAM", "iam.upstream.apple.key-id=KEY",
        "iam.upstream.apple.private-key=" + key,
        "iam.upstream.zalo-web.app-id=123", "iam.upstream.zalo-web.secret-key=zs",
        "spring.security.oauth2.client.registration.other.client-id=o",
        "spring.security.oauth2.client.registration.other.client-secret=s",
        "spring.security.oauth2.client.registration.other.authorization-grant-type=authorization_code",
        "spring.security.oauth2.client.registration.other.redirect-uri={baseUrl}/login/oauth2/code/{registrationId}",
        "spring.security.oauth2.client.provider.other.authorization-uri=https://idp.example/authorize",
        "spring.security.oauth2.client.provider.other.token-uri=https://idp.example/token",
        "spring.security.oauth2.client.provider.other.jwk-set-uri=https://idp.example/jwks",
        "spring.security.oauth2.client.provider.other.user-name-attribute=sub")
        .run(context -> {
          assertThat(ids(context.getBean(ClientRegistrationRepository.class))).containsExactlyInAnyOrder("other", "apple", "zalo");
          ClientRegistrationRepository repository = context.getBean(ClientRegistrationRepository.class);
          ClientRegistration apple = repository.findByRegistrationId("apple");
          assertThat(apple.getScopes()).containsExactly("openid");
          assertThat(apple.getProviderDetails().getIssuerUri()).isEqualTo("https://appleid.apple.com");
          assertThat(apple.getClientSecret()).isNotBlank().doesNotContain("BEGIN");
          ClientRegistration zalo = repository.findByRegistrationId("zalo");
          assertThat(zalo.getProviderDetails().getAuthorizationUri()).isEqualTo("https://oauth.zaloapp.com/v4/permission");
          assertThat(zalo.getProviderDetails().getTokenUri()).isEqualTo("https://oauth.zaloapp.com/v4/access_token");
        });
  }

  @Test
  void aHalfConfiguredAppleStopsStartupWithoutNamingValues() {
    runner.withPropertyValues("iam.upstream.apple.client-id=com.example.web", "iam.upstream.apple.team-id=TEAM-SECRETISH")
        .run(context -> {
          assertThat(context).hasFailed();
          assertThat(context.getStartupFailure()).hasRootCauseInstanceOf(IllegalStateException.class)
              .hasMessageContaining("Apple sign-in is half-configured").hasMessageContaining("IAM_APPLE_KEY_ID")
              .hasMessageContaining("IAM_APPLE_PRIVATE_KEY").hasMessageNotContaining("TEAM-SECRETISH");
        });
    logs.assertLogged(Severity.CRITICAL, "com.mnd.iam.domain.authentication.config.UpstreamAdaptersConfiguration",
        "auth.startup.failed problems=1 reason=halfConfiguredUpstream");
    logs.assertNotContains("TEAM-SECRETISH");
  }

  @Test
  void aHalfConfiguredZaloStopsStartup() {
    runner.withPropertyValues("iam.upstream.zalo-web.app-id=123").run(context -> {
      assertThat(context).hasFailed();
      assertThat(context.getStartupFailure()).hasMessageContaining("IAM_ZALO_WEB_SECRET_KEY");
    });
  }

  @Test
  void aBadAppleKeyStopsStartupWithoutEchoingIt() {
    runner.withPropertyValues(
        "iam.upstream.apple.client-id=c", "iam.upstream.apple.team-id=t", "iam.upstream.apple.key-id=k",
        "iam.upstream.apple.private-key=bm90LWEta2V5LWF0LWFsbA==").run(context -> {
          assertThat(context).hasFailed();
          assertThat(context.getStartupFailure()).hasMessageContaining("IAM_APPLE_PRIVATE_KEY")
              .hasMessageNotContaining("bm90LWEta2V5");
        });
  }
}
