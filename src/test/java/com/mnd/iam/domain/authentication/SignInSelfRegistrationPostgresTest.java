package com.mnd.iam.domain.authentication;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import com.mnd.iam.testsupport.StubOidcProvider;
import java.net.http.HttpResponse;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** E03-T03 with {@code iam.self-registration.enabled=true}: an unknown upstream subject gets an identity. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {"spring.datasource.hikari.maximum-pool-size=4", "iam.self-registration.enabled=true"})
@Import(PostgresTestConfiguration.class)
class SignInSelfRegistrationPostgresTest {

  private static final StubOidcProvider UPSTREAM = start();

  private static StubOidcProvider start() {
    try {
      return new StubOidcProvider("stub-client");
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  @DynamicPropertySource
  static void upstream(DynamicPropertyRegistry registry) {
    String registration = "spring.security.oauth2.client.registration.stub.";
    registry.add(registration + "client-id", () -> "stub-client");
    registry.add(registration + "client-secret", () -> "stub-secret");
    registry.add(registration + "scope", () -> "openid");
    registry.add(registration + "authorization-grant-type", () -> "authorization_code");
    registry.add(registration + "redirect-uri", () -> "{baseUrl}/login/oauth2/code/{registrationId}");
    registry.add("spring.security.oauth2.client.provider.stub.issuer-uri", UPSTREAM::issuer);
  }

  @AfterAll
  static void stop() {
    UPSTREAM.close();
  }

  @RegisterExtension final LogCapture logs = new LogCapture();

  @LocalServerPort int port;
  @Autowired IdentityResolutionContract identities;

  @Test
  void anUnknownSubjectIsProvisionedOnItsFirstSignInAndRecognisedOnTheSecond() {
    String subject = "newcomer-" + UUID.randomUUID();
    assertThat(identities.resolveVerifiedIdentity("stub", subject)).isEmpty();
    UPSTREAM.nextSubject(subject);
    String base = "http://localhost:" + port;

    for (int round = 0; round < 2; round++) {
      BrowserSession browser = new BrowserSession();
      HttpResponse<String> start = browser.get(base + "/oauth2/authorization/stub");
      HttpResponse<String> upstream = browser.get(BrowserSession.location(start));
      HttpResponse<String> callback = browser.get(BrowserSession.location(upstream));
      assertThat(callback.statusCode()).isEqualTo(302);
      assertThat(BrowserSession.location(callback)).isEqualTo(base + "/login");
      assertThat(browser.get(base + "/login").body()).contains("You are signed in");
      UPSTREAM.nextSubject(subject);
    }
    assertThat(identities.resolveVerifiedIdentity("stub", subject)).isPresent();
    logs.assertLogged(Severity.NOTICE, "audit.authentication.login", "auth.login.succeeded provider=stub authIdentity=");
    logs.assertNotContains(subject);
  }
}
