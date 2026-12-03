package com.mnd.iam.domain.authentication;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.authentication.config.AppleKeys;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.dto.ProvisionedIdentity;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import com.mnd.iam.testsupport.StubOidcProvider;
import com.mnd.iam.testsupport.StubZaloWebProvider;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import java.net.http.HttpResponse;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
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

/**
 * E03-T12 (Apple) and E03-T13 (Zalo web) through real HTTP against in-process upstreams: Apple on an OIDC stub that
 * serves Apple's paths, Zalo on a stub of Open API v4. Apple's client secret is checked as an ES256 JWT from a key
 * generated here; Zalo's authorization request carries {@code app_id} and PKCE and its token exchange the secret
 * header and the verifier. Real providers: host-only (needs credentials).
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class SignInAppleZaloPostgresTest {

  private static final String APPLE_CLIENT = "com.example.services";
  private static final String ZALO_SECRET = "zalo-test-secret-" + UUID.randomUUID();
  private static final KeyPair APPLE_KEY = AppleKeys.generate();
  private static final StubOidcProvider APPLE = apple();
  private static final StubZaloWebProvider ZALO = zalo();

  private static StubOidcProvider apple() {
    try {
      return new StubOidcProvider(APPLE_CLIENT);
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static StubZaloWebProvider zalo() {
    try {
      return new StubZaloWebProvider("1234567890", ZALO_SECRET);
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  @DynamicPropertySource
  static void upstreams(DynamicPropertyRegistry registry) {
    registry.add("iam.upstream.apple.client-id", () -> APPLE_CLIENT);
    registry.add("iam.upstream.apple.team-id", () -> "TEAM123456");
    registry.add("iam.upstream.apple.key-id", () -> "KEY1234567");
    registry.add("iam.upstream.apple.private-key", () -> AppleKeys.pem(APPLE_KEY));
    registry.add("iam.upstream.apple.base-url", APPLE::issuer);
    registry.add("iam.upstream.zalo-web.app-id", () -> "1234567890");
    registry.add("iam.upstream.zalo-web.secret-key", () -> ZALO_SECRET);
    registry.add("iam.upstream.zalo-web.oauth-base-url", ZALO::baseUrl);
    registry.add("iam.upstream.zalo-web.graph-base-url", ZALO::baseUrl);
  }

  @AfterAll
  static void stop() {
    APPLE.close();
    ZALO.close();
  }

  @RegisterExtension final LogCapture logs = new LogCapture();

  @LocalServerPort int port;
  @Autowired IdentityResolutionContract identities;

  private String base() {
    return "http://localhost:" + port;
  }

  @Test
  void theLoginPageOffersBothAdapters() {
    HttpResponse<String> login = new BrowserSession().get(base() + "/login");
    assertThat(login.body()).contains("/oauth2/authorization/apple").contains("/oauth2/authorization/zalo");
  }

  @Test
  void aKnownAppleSubjectSignsInWithAnEs256ClientSecret() throws Exception {
    String subject = "apple-" + UUID.randomUUID();
    ProvisionedIdentity identity = identities.provisionFederatedIdentity("apple", subject,
        IdentityProvenance.signIn(APPLE.issuer()));
    APPLE.nextSubject(subject);
    BrowserSession browser = new BrowserSession();

    HttpResponse<String> start = browser.get(base() + "/oauth2/authorization/apple");
    assertThat(start.statusCode()).isEqualTo(302);
    String upstreamUrl = BrowserSession.location(start);
    assertThat(upstreamUrl).startsWith(APPLE.issuer() + "/auth/authorize").contains("scope=openid")
        .doesNotContain("response_mode");
    HttpResponse<String> upstream = browser.get(upstreamUrl);
    HttpResponse<String> callback = browser.get(BrowserSession.location(upstream));
    assertThat(callback.statusCode()).isEqualTo(302);
    assertThat(BrowserSession.location(callback)).doesNotContain("error");

    SignedJWT secret = SignedJWT.parse(APPLE.lastTokenRequest().get("client_secret"));
    assertThat(secret.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
    assertThat(secret.getHeader().getKeyID()).isEqualTo("KEY1234567");
    assertThat(secret.verify(new ECDSAVerifier((ECPublicKey) APPLE_KEY.getPublic()))).isTrue();
    assertThat(secret.getJWTClaimsSet().getIssuer()).isEqualTo("TEAM123456");
    assertThat(secret.getJWTClaimsSet().getSubject()).isEqualTo(APPLE_CLIENT);
    assertThat(secret.getJWTClaimsSet().getAudience()).containsExactly("https://appleid.apple.com");
    assertThat(APPLE.lastTokenRequest().get("client_id")).isEqualTo(APPLE_CLIENT);

    logs.assertLogged(Severity.NOTICE, "audit.authentication.login",
        "auth.login.succeeded provider=apple authIdentity=" + identity.authIdentityId() + " created=false");
    logs.assertNotContains(subject, APPLE.lastIdToken(), APPLE.lastTokenRequest().get("client_secret"),
        AppleKeys.pem(APPLE_KEY));
  }

  @Test
  void anUnknownAppleSubjectIsRefused() {
    APPLE.nextSubject("apple-stranger-" + UUID.randomUUID());
    BrowserSession browser = new BrowserSession();
    HttpResponse<String> upstream = browser.get(BrowserSession.location(browser.get(base() + "/oauth2/authorization/apple")));
    HttpResponse<String> callback = browser.get(BrowserSession.location(upstream));
    assertThat(BrowserSession.location(callback)).isEqualTo(base() + "/login?error");
    logs.assertLogged(Severity.WARNING, "audit.authentication.login", "auth.login.failed provider=apple reason=unknownIdentity");
  }

  @Test
  void aKnownZaloUserSignsInThroughV4WithPkceAndTheSecretHeader() {
    String subject = "zalo-" + UUID.randomUUID();
    ProvisionedIdentity identity = identities.provisionFederatedIdentity("zalo", subject,
        IdentityProvenance.signIn("zalo"));
    ZALO.nextUser(subject);
    BrowserSession browser = new BrowserSession();

    HttpResponse<String> start = browser.get(base() + "/oauth2/authorization/zalo");
    assertThat(start.statusCode()).isEqualTo(302);
    String upstreamUrl = BrowserSession.location(start);
    assertThat(upstreamUrl).startsWith(ZALO.baseUrl() + "/v4/permission");
    HttpResponse<String> upstream = browser.get(upstreamUrl);
    assertThat(upstream.statusCode()).isEqualTo(302);
    assertThat(ZALO.lastAuthorizeQuery()).contains("app_id=1234567890").contains("code_challenge_method=S256")
        .doesNotContain("client_id");
    HttpResponse<String> callback = browser.get(BrowserSession.location(upstream));
    assertThat(callback.statusCode()).isEqualTo(302);
    assertThat(BrowserSession.location(callback)).doesNotContain("error");

    logs.assertLogged(Severity.NOTICE, "audit.authentication.login",
        "auth.login.succeeded provider=zalo authIdentity=" + identity.authIdentityId() + " created=false");
    logs.assertNotContains(subject, ZALO_SECRET, ZALO.lastAccessToken());
  }

  @Test
  void anUnknownZaloUserIsRefused() {
    ZALO.nextUser("zalo-stranger-" + UUID.randomUUID());
    BrowserSession browser = new BrowserSession();
    HttpResponse<String> upstream = browser.get(BrowserSession.location(browser.get(base() + "/oauth2/authorization/zalo")));
    HttpResponse<String> callback = browser.get(BrowserSession.location(upstream));
    assertThat(BrowserSession.location(callback)).isEqualTo(base() + "/login?error");
    logs.assertLogged(Severity.WARNING, "audit.authentication.login", "auth.login.failed provider=zalo reason=unknownIdentity");
  }

  @Test
  void aForgedZaloCallbackIsRejectedWithAWarning() {
    BrowserSession browser = new BrowserSession();
    browser.get(base() + "/oauth2/authorization/zalo");
    HttpResponse<String> callback = browser.get(base() + "/login/oauth2/code/zalo?code=forged&state=forged");
    assertThat(BrowserSession.location(callback)).isEqualTo(base() + "/login?error");
    logs.assertLogged(Severity.WARNING, "audit.authentication.login", "auth.login.failed path=/login/oauth2/code/zalo reason=upstreamRejected");
  }
}
