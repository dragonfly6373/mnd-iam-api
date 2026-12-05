package com.mnd.iam.domain.authentication;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.sso.service.BrowserClientContract;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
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
  @Autowired RegisteredClientRepository clients;
  @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;

  private String base() {
    return "http://localhost:" + port;
  }

  /** A public authorization-code client; {@code selfRegistration} {@code null} leaves the setting out. */
  private String registerClient(Boolean selfRegistration) {
    String clientId = "app-" + UUID.randomUUID();
    ClientSettings.Builder settings = ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false);
    if (selfRegistration != null) {
      settings.setting(BrowserClientContract.SELF_REGISTRATION_SETTING, selfRegistration);
    }
    clients.save(RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId(clientId)
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .redirectUri("http://localhost:5173/callback")
        .scope("openid")
        .clientSettings(settings.build())
        .build());
    return clientId;
  }

  /** Authorize through the client, sign in at the upstream, and return the callback response. */
  private HttpResponse<String> signInThrough(String clientId) {
    BrowserSession browser = new BrowserSession();
    String authorize = base() + "/oauth2/authorize?response_type=code&client_id=" + clientId + "&scope=openid"
        + "&redirect_uri=http://localhost:5173/callback&state=s1"
        + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
    assertThat(browser.get(authorize).statusCode()).isEqualTo(302);
    HttpResponse<String> start = browser.get(base() + "/oauth2/authorization/stub");
    HttpResponse<String> upstream = browser.get(BrowserSession.location(start));
    return browser.get(BrowserSession.location(upstream));
  }

  @Test
  void aClientThatAllowsItProvisionsAnUnknownSubjectAndRecognisesItTheSecondTime() {
    String subject = "newcomer-" + UUID.randomUUID();
    String clientId = registerClient(true);
    assertThat(identities.resolveVerifiedIdentity("stub", subject)).isEmpty();

    for (int round = 0; round < 2; round++) {
      UPSTREAM.nextSubject(subject);
      HttpResponse<String> callback = signInThrough(clientId);
      assertThat(callback.statusCode()).isEqualTo(302);
      assertThat(BrowserSession.location(callback)).startsWith(base() + "/oauth2/authorize?");
    }
    assertThat(identities.resolveVerifiedIdentity("stub", subject)).isPresent();
    assertThat(holders(subject)).isEqualTo(1);
    logs.assertLogged(Severity.NOTICE, "audit.identity.provisioning", "identity.accountHolder.created provider=stub");
    logs.assertLogged(Severity.NOTICE, "audit.authentication.login", "auth.login.succeeded provider=stub authIdentity=");
    logs.assertNotContains(subject);
  }

  @Test
  void aClientWithoutTheSettingOrWithItOffRefusesAnUnknownSubjectAndCreatesNoAccount() {
    for (Boolean setting : new Boolean[] {null, false}) {
      String subject = "stranger-" + UUID.randomUUID();
      String clientId = registerClient(setting);
      UPSTREAM.nextSubject(subject);
      HttpResponse<String> callback = signInThrough(clientId);
      assertThat(BrowserSession.location(callback)).isEqualTo(base() + "/login?error");
      assertThat(identities.resolveVerifiedIdentity("stub", subject)).isEmpty();
      assertThat(holders(subject)).isZero();
      logs.assertLogged(Severity.WARNING, "audit.authentication.login",
          "auth.login.failed provider=stub reason=unknownIdentity detail=clientNotAllowedToRegister clientId=" + clientId);
      logs.assertNotContains(subject);
    }
  }

  @Test
  void anExistingPersonSignsInThroughAClientThatDoesNotAllowRegistration() {
    String subject = "known-" + UUID.randomUUID();
    identities.provisionFederatedIdentity("stub", subject, IdentityProvenance.signIn(UPSTREAM.issuer()));
    UPSTREAM.nextSubject(subject);
    HttpResponse<String> callback = signInThrough(registerClient(false));
    assertThat(BrowserSession.location(callback)).startsWith(base() + "/oauth2/authorize?");
  }

  @Test
  void aPersonWithoutAnAccountHolderGetsOneOnceThroughABuyerClientButNotThroughAnotherClient() {
    String subject = "legacy-" + UUID.randomUUID();
    identities.provisionFederatedIdentity("stub", subject, IdentityProvenance.signIn(UPSTREAM.issuer()));
    assertThat(holders(subject)).isZero();

    UPSTREAM.nextSubject(subject);
    assertThat(BrowserSession.location(signInThrough(registerClient(false)))).startsWith(base() + "/oauth2/authorize?");
    assertThat(holders(subject)).isZero();

    for (int round = 0; round < 2; round++) {
      UPSTREAM.nextSubject(subject);
      assertThat(BrowserSession.location(signInThrough(registerClient(true)))).startsWith(base() + "/oauth2/authorize?");
      assertThat(holders(subject)).isEqualTo(1);
    }
    logs.assertNotContains(subject);
  }

  private int holders(String subject) {
    return jdbc.queryForObject("SELECT count(*) FROM account_holder WHERE provider_id = 'stub' AND external_id = ? AND deleted_at IS NULL",
        Integer.class, subject);
  }

  @Test
  void aSignInThatBelongsToNoClientCreatesNoAccount() {
    String subject = "direct-" + UUID.randomUUID();
    UPSTREAM.nextSubject(subject);
    BrowserSession browser = new BrowserSession();
    HttpResponse<String> start = browser.get(base() + "/oauth2/authorization/stub");
    HttpResponse<String> callback = browser.get(BrowserSession.location(browser.get(BrowserSession.location(start))));
    assertThat(BrowserSession.location(callback)).isEqualTo(base() + "/login?error");
    assertThat(identities.resolveVerifiedIdentity("stub", subject)).isEmpty();
  }
}
