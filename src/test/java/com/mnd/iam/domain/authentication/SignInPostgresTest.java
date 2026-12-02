package com.mnd.iam.domain.authentication;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.dto.ProvisionedIdentity;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import com.mnd.iam.testsupport.StubOidcProvider;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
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
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * E03-T03 through real HTTP, cookies, and PostgreSQL: an authorization request is sent to the
 * sign-in page, signs in at a stubbed upstream OIDC provider, and resumes into an authorization code.
 * The session lives in PostgreSQL and holds no upstream token or subject. Unknown subjects, a forged
 * callback, and a missing provider are refused without detail.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class SignInPostgresTest {

  private static final StubOidcProvider UPSTREAM = startUpstream();

  private static StubOidcProvider startUpstream() {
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
    registry.add(registration + "client-name", () -> "Stub IdP");
    registry.add(registration + "scope", () -> "openid");
    registry.add(registration + "authorization-grant-type", () -> "authorization_code");
    registry.add(registration + "redirect-uri", () -> "{baseUrl}/login/oauth2/code/{registrationId}");
    registry.add("spring.security.oauth2.client.provider.stub.issuer-uri", UPSTREAM::issuer);
  }

  @AfterAll
  static void stopUpstream() {
    UPSTREAM.close();
  }

  @RegisterExtension final LogCapture logs = new LogCapture();

  @LocalServerPort int port;
  @Autowired RegisteredClientRepository clients;
  @Autowired IdentityResolutionContract identities;
  @Autowired JdbcTemplate jdbc;

  private String base() {
    return "http://localhost:" + port;
  }

  private String registerClient() {
    String clientId = "spa-" + UUID.randomUUID();
    clients.save(RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId(clientId)
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .redirectUri("http://localhost:5173/callback")
        .scope("openid")
        .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false).build())
        .build());
    return clientId;
  }

  private String authorizeUrl(String clientId) {
    return base() + "/oauth2/authorize?response_type=code&client_id=" + clientId + "&scope=openid"
        + "&redirect_uri=http://localhost:5173/callback&state=s1"
        + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
  }

  /** Authorize, sign in at the upstream, and return the callback response of this service. */
  private HttpResponse<String> signInAtUpstream(BrowserSession browser, String clientId) {
    HttpResponse<String> authorize = browser.get(authorizeUrl(clientId));
    assertThat(authorize.statusCode()).isEqualTo(302);
    assertThat(BrowserSession.location(authorize)).isEqualTo(base() + "/login");
    HttpResponse<String> start = browser.get(base() + "/oauth2/authorization/stub");
    assertThat(start.statusCode()).isEqualTo(302);
    String upstreamUrl = BrowserSession.location(start);
    assertThat(upstreamUrl).startsWith(UPSTREAM.issuer() + "/authorize");
    HttpResponse<String> upstream = browser.get(upstreamUrl);
    assertThat(upstream.statusCode()).isEqualTo(302);
    return browser.get(BrowserSession.location(upstream));
  }

  @Test
  void aKnownSubjectSignsInAndResumesTheAuthorizationRequest() {
    String subject = "subject-" + UUID.randomUUID();
    ProvisionedIdentity identity = identities.provisionFederatedIdentity("stub", subject,
        IdentityProvenance.signIn(UPSTREAM.issuer()));
    UPSTREAM.nextSubject(subject);
    BrowserSession browser = new BrowserSession();
    String clientId = registerClient();

    HttpResponse<String> login = browser.get(base() + "/login");
    assertThat(login.statusCode()).isEqualTo(200);
    assertThat(login.body()).contains("/oauth2/authorization/stub").contains("Stub IdP")
        .doesNotContain("type=\"password\"").doesNotContain("<form");

    HttpResponse<String> callback = signInAtUpstream(browser, clientId);
    assertThat(callback.statusCode()).isEqualTo(302);
    // The saved authorization request is replayed after sign-in...
    assertThat(BrowserSession.location(callback)).startsWith(base() + "/oauth2/authorize?");
    HttpResponse<String> resumed = browser.get(BrowserSession.location(callback));
    // ...and the authorization server answers with a code for the client.
    assertThat(resumed.statusCode()).isEqualTo(302);
    assertThat(BrowserSession.location(resumed)).startsWith("http://localhost:5173/callback?code=")
        .contains("state=s1");
    logs.assertLogged(Severity.NOTICE, "audit.authentication.login",
        "auth.login.succeeded provider=stub authIdentity=" + identity.authIdentityId() + " created=false");

    // The session is in PostgreSQL, under the identity id, and holds no upstream token or subject.
    assertThat(jdbc.queryForObject("SELECT count(*) FROM spring_session WHERE principal_name = ?", Integer.class,
        identity.authIdentityId())).isGreaterThanOrEqualTo(1);
    List<byte[]> attributes = jdbc.query(
        "SELECT a.attribute_bytes FROM spring_session_attributes a JOIN spring_session s "
            + "ON s.primary_id = a.session_primary_id WHERE s.principal_name = ?",
        (rs, row) -> rs.getBytes(1), identity.authIdentityId());
    assertThat(attributes).isNotEmpty();
    for (byte[] bytes : attributes) {
      String text = new String(bytes, StandardCharsets.ISO_8859_1);
      assertThat(text).doesNotContain(subject).doesNotContain(UPSTREAM.lastIdToken()).doesNotContain("stub-access")
          .doesNotContain("stub-secret");
    }
    logs.assertNotContains(subject, UPSTREAM.lastIdToken());
  }

  @Test
  void anUnknownSubjectIsRefusedWithAGenericPageAndNoSession() {
    String subject = "stranger-" + UUID.randomUUID();
    UPSTREAM.nextSubject(subject);
    BrowserSession browser = new BrowserSession();
    String clientId = registerClient();

    HttpResponse<String> callback = signInAtUpstream(browser, clientId);
    assertThat(callback.statusCode()).isEqualTo(302);
    assertThat(BrowserSession.location(callback)).isEqualTo(base() + "/login?error");
    HttpResponse<String> page = browser.get(BrowserSession.location(callback));
    assertThat(page.body()).contains("Sign-in failed").doesNotContain("unknownIdentity").doesNotContain(subject);
    logs.assertLogged(Severity.WARNING, "audit.authentication.login", "auth.login.failed provider=stub reason=unknownIdentity");
    logs.assertNotContains(subject);
    // Still not signed in: the authorization request goes back to the sign-in page.
    HttpResponse<String> again = browser.get(authorizeUrl(clientId));
    assertThat(BrowserSession.location(again)).isEqualTo(base() + "/login");
  }

  @Test
  void aCallbackWithAForgedStateIsRejectedWithAWarning() {
    BrowserSession browser = new BrowserSession();
    browser.get(base() + "/oauth2/authorization/stub");
    HttpResponse<String> callback = browser.get(base() + "/login/oauth2/code/stub?code=forged&state=forged");
    assertThat(callback.statusCode()).isEqualTo(302);
    assertThat(BrowserSession.location(callback)).isEqualTo(base() + "/login?error");
    logs.assertLogged(Severity.WARNING, "audit.authentication.login", "auth.login.failed path=/login/oauth2/code/stub reason=upstreamRejected");
  }

  @Test
  void aProviderThatIsNotConfiguredIsNotServed() {
    HttpResponse<String> response = new BrowserSession().get(base() + "/oauth2/authorization/unknown");
    assertThat(response.statusCode()).isNotEqualTo(200);
    assertThat(response.headers().firstValue("Location").orElse("")).doesNotContain(UPSTREAM.issuer());
  }

  @Test
  void otherPathsStayDeniedAndTheLoginPageSendsNoUpstreamDetail() {
    BrowserSession browser = new BrowserSession();
    HttpResponse<String> denied = browser.get(base() + "/login/anything");
    // Denied by chain 2; an anonymous browser is sent back to the sign-in page, never served.
    assertThat(denied.statusCode()).isEqualTo(302);
    assertThat(BrowserSession.location(denied)).isEqualTo(base() + "/login");
    assertThat(browser.get(base() + "/health").statusCode()).isEqualTo(200);
    HttpResponse<String> page = browser.get(base() + "/login");
    assertThat(page.headers().firstValue("Cache-Control").orElse("")).contains("no-store");
    assertThat(page.headers().firstValue("X-Frame-Options").orElse("")).isEqualToIgnoringCase("DENY");
  }
}
