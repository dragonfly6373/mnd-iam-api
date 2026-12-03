package com.mnd.iam.domain.authentication;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.mfa.dto.DeviceCheck;
import com.mnd.iam.domain.mfa.service.DevOtpSink;
import com.mnd.iam.domain.mfa.service.TrustedDeviceContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import com.mnd.iam.testsupport.StubOidcProvider;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * E04-T04 (store-api ADR-029 D1, D2, D7): the new-device step in the authorization flow, through real HTTP. Without a
 * verified phone a device is registered unverified; with one, a device needs a phone code once and the cookie then
 * carries the trust.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class SignInDevicePostgresTest {

  private static final String REDIRECT = "http://localhost:5173/callback";
  private static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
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
  @Autowired RegisteredClientRepository clients;
  @Autowired IdentityResolutionContract identities;
  @Autowired DevOtpSink sink;
  @Autowired TrustedDeviceContract trusted;
  @Autowired JdbcTemplate jdbc;

  private String base() {
    return "http://localhost:" + port;
  }

  private record Person(String subject, String id, String phone) {}

  private Person person(boolean withPhone) {
    String subject = "subject-" + UUID.randomUUID();
    String id = identities.provisionFederatedIdentity("stub", subject, IdentityProvenance.signIn(UPSTREAM.issuer()))
        .authIdentityId();
    String phone = null;
    if (withPhone) {
      phone = "+849" + String.format("%08d", Math.abs(UUID.randomUUID().getMostSignificantBits()) % 100_000_000);
      jdbc.update("INSERT INTO auth_verification (id, auth_identity_id, entity_id, entity_type, code_provider, verified_at, "
          + "requested_at) VALUES (?, ?, ?, 'phone', 'zalo_zns', now(), now())", "v-" + UUID.randomUUID(), id, phone);
    }
    return new Person(subject, id, phone);
  }

  private String registerClient() {
    String clientId = "admin-" + UUID.randomUUID();
    clients.save(RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId(clientId)
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
        .redirectUri(REDIRECT)
        .scope("openid")
        .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false).build())
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5))
            .refreshTokenTimeToLive(Duration.ofDays(7)).reuseRefreshTokens(false).build())
        .build());
    return clientId;
  }

  private String authorizeUrl(String clientId, String state) {
    return base() + "/oauth2/authorize?response_type=code&client_id=" + clientId + "&scope=openid&redirect_uri="
        + URLEncoder.encode(REDIRECT, StandardCharsets.UTF_8) + "&state=" + state + "&code_challenge=" + CHALLENGE
        + "&code_challenge_method=S256";
  }

  /** Signs in upstream in a fresh browser; returns where the replayed authorization request ended. */
  private HttpResponse<String> signIn(BrowserSession browser, String clientId, String subject) {
    UPSTREAM.nextSubject(subject);
    browser.get(authorizeUrl(clientId, "s1"));
    HttpResponse<String> start = browser.get(base() + "/oauth2/authorization/stub");
    HttpResponse<String> upstream = browser.get(BrowserSession.location(start));
    HttpResponse<String> callback = browser.get(BrowserSession.location(upstream));
    return browser.get(BrowserSession.location(callback));
  }

  private int devices(Person person, String where) {
    return jdbc.queryForObject("SELECT count(*) FROM auth_trusted_device WHERE auth_identity_id = ? AND " + where,
        Integer.class, person.id());
  }

  @Test
  void aPersonWithoutAVerifiedPhoneIsNeverAskedAndNoDeviceIsRegistered() {
    Person person = person(false);
    String clientId = registerClient();
    BrowserSession browser = new BrowserSession();

    HttpResponse<String> resumed = signIn(browser, clientId, person.subject());

    assertThat(BrowserSession.location(resumed)).startsWith(REDIRECT + "?code=");
    assertThat(devices(person, "true")).isZero();
    assertThat(browser.cookie(base() + "/oauth2/authorize", "IAM_DEVICE")).isNull();
    assertThat(BrowserSession.location(browser.get(authorizeUrl(clientId, "s2")))).startsWith(REDIRECT + "?code=");
    assertThat(devices(person, "true")).isZero();
  }

  /** Signs in, passes the code step with or without the trust choice; returns the browser (its session is signed in). */
  private BrowserSession passCode(Person person, String clientId, String trustField) {
    BrowserSession browser = new BrowserSession();
    HttpResponse<String> resumed = signIn(browser, clientId, person.subject());
    assertThat(URI.create(BrowserSession.location(resumed)).getPath()).isEqualTo("/login/device");
    HttpResponse<String> page = browser.get(BrowserSession.location(resumed));
    assertThat(page.body()).contains("Send a code");
    // A page load sent nothing.
    assertThat(sink.lastCode(person.phone())).isNull();

    HttpResponse<String> sent = browser.submit(base() + "/login/device/send", "_csrf=" + BrowserSession.csrfToken(page));
    assertThat(sent.statusCode()).isEqualTo(302);
    HttpResponse<String> codePage = browser.get(BrowserSession.location(sent));
    assertThat(codePage.body()).contains("+84");
    // The trust choice is offered and is not ticked by default.
    assertThat(codePage.body()).contains("name=\"trustDevice\"").doesNotContain("checked");
    String code = sink.lastCode(person.phone());
    String wrong = code.equals("000000") ? "111111" : "000000";

    HttpResponse<String> refused = browser.submit(base() + "/login/device", "code=" + wrong + "&" + trustField
        + "_csrf=" + BrowserSession.csrfToken(codePage));
    assertThat(refused.statusCode()).isEqualTo(200);
    assertThat(refused.body()).contains("That code was not accepted");
    assertThat(devices(person, "true")).isZero();
    // The gate still stops the authorization request.
    assertThat(URI.create(BrowserSession.location(browser.get(authorizeUrl(clientId, "s2")))).getPath()).isEqualTo("/login/device");

    HttpResponse<String> codePage2 = browser.get(base() + "/login/device");
    HttpResponse<String> done = browser.submit(base() + "/login/device", "code=" + code + "&" + trustField
        + "_csrf=" + BrowserSession.csrfToken(codePage2));
    assertThat(done.statusCode()).isEqualTo(302);
    assertThat(BrowserSession.location(browser.get(BrowserSession.location(done)))).startsWith(REDIRECT + "?code=");
    logs.assertNotContains(code, person.phone());
    return browser;
  }

  @Test
  void aNewDeviceWithAVerifiedPhoneNeedsACodeAndTheTickedChoiceTrustsItUntilRevoked() {
    Person person = person(true);
    String clientId = registerClient();

    BrowserSession browser = passCode(person, clientId, "trustDevice=true&");

    assertThat(devices(person, "verified_by = 'PHONE_OTP' AND revoked_at IS NULL")).isEqualTo(1);
    String token = browser.cookie(base() + "/oauth2/authorize", "IAM_DEVICE");
    assertThat(token).isNotBlank();
    // The cookie now carries the trust: a new authorization needs no code.
    assertThat(BrowserSession.location(browser.get(authorizeUrl(clientId, "s3")))).startsWith(REDIRECT + "?code=");

    jdbc.update("UPDATE auth_trusted_device SET revoked_at = now() WHERE auth_identity_id = ?", person.id());
    // The session that passed the code is not asked again, but the device itself is no longer trusted.
    assertThat(trusted.check(person.id(), token, null).outcome()).isEqualTo(DeviceCheck.Outcome.CHALLENGE_REQUIRED);
  }

  @Test
  void withoutTheChoiceTheCodeCountsForThisSessionOnlyAndNothingIsTrusted() {
    Person person = person(true);
    String clientId = registerClient();

    BrowserSession browser = passCode(person, clientId, "");

    assertThat(devices(person, "true")).isZero();
    assertThat(browser.cookie(base() + "/oauth2/authorize", "IAM_DEVICE")).isNull();
    // The same session is not asked again...
    assertThat(BrowserSession.location(browser.get(authorizeUrl(clientId, "s3")))).startsWith(REDIRECT + "?code=");
    // ...but a new browser is.
    HttpResponse<String> another = signIn(new BrowserSession(), clientId, person.subject());
    assertThat(URI.create(BrowserSession.location(another)).getPath()).isEqualTo("/login/device");
  }
}
