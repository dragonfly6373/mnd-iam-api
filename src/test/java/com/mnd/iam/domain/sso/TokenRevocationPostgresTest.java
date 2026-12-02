package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.dto.ProvisionedIdentity;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.sso.dto.RevocationReason;
import com.mnd.iam.domain.sso.dto.RevocationResult;
import com.mnd.iam.domain.sso.service.TokenRevocationContract;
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
import java.time.Instant;
import java.util.Map;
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
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * E03-T07 through real HTTP: client revocation at {@code /oauth2/revoke} (public client, no secret), revocation of
 * everything an identity holds (tokens, sessions, access-token cutoff), and RP-initiated logout.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {"spring.datasource.hikari.maximum-pool-size=4"})
@Import(PostgresTestConfiguration.class)
class TokenRevocationPostgresTest {

  private static final String REDIRECT = "http://localhost:5173/callback";
  private static final String POST_LOGOUT = "http://localhost:5173/signed-out";
  private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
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
  @Autowired TokenRevocationContract revocation;
  @Autowired JdbcTemplate jdbc;
  @Autowired JsonMapper json;

  private record SignedIn(BrowserSession browser, Map<String, Object> tokens, String clientId) {
    String access() {
      return (String) tokens.get("access_token");
    }

    String refresh() {
      return (String) tokens.get("refresh_token");
    }

    String idToken() {
      return (String) tokens.get("id_token");
    }
  }

  private String base() {
    return "http://localhost:" + port;
  }

  private String registerClient() {
    String clientId = "market-" + UUID.randomUUID();
    clients.save(RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId(clientId)
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
        .redirectUri(REDIRECT)
        .postLogoutRedirectUri(POST_LOGOUT)
        .scope("openid")
        .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false).build())
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5))
            .refreshTokenTimeToLive(Duration.ofDays(7)).reuseRefreshTokens(false).build())
        .build());
    return clientId;
  }

  private String authorizeUrl(String clientId) {
    return base() + "/oauth2/authorize?response_type=code&client_id=" + clientId + "&scope=openid&redirect_uri="
        + URLEncoder.encode(REDIRECT, StandardCharsets.UTF_8) + "&state=s1&code_challenge=" + CHALLENGE
        + "&code_challenge_method=S256";
  }

  /** Signs in at the stubbed upstream in {@code browser} (or continues its session) and exchanges the code. */
  private SignedIn signIn(BrowserSession browser, String clientId, String subject) {
    HttpResponse<String> first = browser.get(authorizeUrl(clientId));
    String redirect;
    if (first.headers().firstValue("Location").orElse("").contains("/login")) {
      UPSTREAM.nextSubject(subject);
      HttpResponse<String> start = browser.get(base() + "/oauth2/authorization/stub");
      HttpResponse<String> upstream = browser.get(BrowserSession.location(start));
      HttpResponse<String> callback = browser.get(BrowserSession.location(upstream));
      redirect = BrowserSession.location(browser.get(BrowserSession.location(callback)));
    } else {
      redirect = BrowserSession.location(first); // already signed in: the session is reused (single sign-on)
    }
    assertThat(redirect).startsWith(REDIRECT + "?code=");
    String code = java.util.Arrays.stream(URI.create(redirect).getRawQuery().split("&"))
        .filter(p -> p.startsWith("code=")).findFirst().orElseThrow().substring(5);
    HttpResponse<String> exchanged = BrowserSession.postForm(base() + "/oauth2/token",
        "grant_type=authorization_code&client_id=" + clientId + "&code=" + code + "&redirect_uri="
            + URLEncoder.encode(REDIRECT, StandardCharsets.UTF_8) + "&code_verifier=" + VERIFIER);
    assertThat(exchanged.statusCode()).as(exchanged.body()).isEqualTo(200);
    return new SignedIn(browser, json.readValue(exchanged.body(), new TypeReference<>() {}), clientId);
  }

  private HttpResponse<String> refresh(SignedIn s) {
    return BrowserSession.postForm(base() + "/oauth2/token",
        "grant_type=refresh_token&client_id=" + s.clientId() + "&refresh_token=" + s.refresh());
  }

  private HttpResponse<String> userInfo(SignedIn s) {
    return BrowserSession.getWith(base() + "/userinfo", "Authorization", "Bearer " + s.access());
  }

  private String newIdentity(String subject) {
    ProvisionedIdentity identity = identities.provisionFederatedIdentity("stub", subject,
        IdentityProvenance.signIn(UPSTREAM.issuer()));
    return identity.authIdentityId();
  }

  private boolean signedInSessionExists(BrowserSession browser, String clientId) {
    String location = browser.get(authorizeUrl(clientId)).headers().firstValue("Location").orElse("");
    return !location.contains("/login");
  }

  @Test
  void aPublicClientRevokesItsRefreshTokenWithoutASecretAndTheAccessTokenStopsWorking() {
    String subject = "subject-" + UUID.randomUUID();
    newIdentity(subject);
    SignedIn signedIn = signIn(new BrowserSession(), registerClient(), subject);
    assertThat(userInfo(signedIn).statusCode()).isEqualTo(200);

    HttpResponse<String> revoked = BrowserSession.postForm(base() + "/oauth2/revoke",
        "token=" + signedIn.refresh() + "&token_type_hint=refresh_token&client_id=" + signedIn.clientId());
    assertThat(revoked.statusCode()).as(revoked.body()).isEqualTo(200);

    HttpResponse<String> refreshed = refresh(signedIn);
    assertThat(refreshed.statusCode()).isEqualTo(400);
    assertThat(refreshed.body()).contains("invalid_grant");
    // Revoking the refresh token takes the access token of the same authorization with it (RFC 7009 §2.1).
    assertThat(userInfo(signedIn).statusCode()).isEqualTo(401);
    logs.assertLogged(Severity.NOTICE, "audit.sso.token", "sso.token.invalidated");
    logs.assertNotContains(signedIn.refresh(), signedIn.access());
  }

  @Test
  void revocationNeedsARegisteredClientAndRefusesAnotherClientsToken() {
    String subject = "subject-" + UUID.randomUUID();
    newIdentity(subject);
    SignedIn signedIn = signIn(new BrowserSession(), registerClient(), subject);
    String other = registerClient();

    // Another public client naming the token gets 200 (RFC 7009: no information) but nothing is revoked.
    BrowserSession.postForm(base() + "/oauth2/revoke", "token=" + signedIn.refresh() + "&client_id=" + other);
    assertThat(refresh(signedIn).statusCode()).isEqualTo(200);

    HttpResponse<String> unknown = BrowserSession.postForm(base() + "/oauth2/revoke",
        "token=" + signedIn.refresh() + "&client_id=nobody-" + UUID.randomUUID());
    assertThat(unknown.statusCode()).isEqualTo(401);
  }

  @Test
  void revokingAnIdentityEndsItsTokensAndSessionsAndRaisesTheAccessTokenCutoff() throws Exception {
    String subject = "subject-" + UUID.randomUUID();
    String identityId = newIdentity(subject);
    String clientId = registerClient();
    BrowserSession browser = new BrowserSession();
    SignedIn signedIn = signIn(browser, clientId, subject);
    assertThat(signedInSessionExists(browser, clientId)).isTrue();
    Instant before = Instant.now().minusSeconds(1);

    RevocationResult result = revocation.revokeAllForIdentity(identityId, RevocationReason.CREDENTIAL_CHANGED);

    assertThat(result.authorizations()).isGreaterThanOrEqualTo(1);
    assertThat(result.sessions()).isEqualTo(1);
    assertThat(refresh(signedIn).statusCode()).isEqualTo(400);
    assertThat(userInfo(signedIn).statusCode()).isEqualTo(401);
    assertThat(signedInSessionExists(browser, clientId)).isFalse();
    assertThat(revocation.isAccessTokenRevoked(identityId, before)).isTrue();
    // A token issued after the cutoff second is not affected, and an identity that was never revoked is clean.
    assertThat(revocation.isAccessTokenRevoked(identityId, Instant.now().plusSeconds(2))).isFalse();
    assertThat(revocation.isAccessTokenRevoked("nobody-" + UUID.randomUUID(), before)).isFalse();
    logs.assertLogged(Severity.NOTICE, "audit.sso.token", "sso.tokens.revoked identity=");
    // Idempotent: a second call removes nothing and does not fail.
    assertThat(revocation.revokeAllForIdentity(identityId, RevocationReason.ADMIN_ACTION))
        .isEqualTo(new RevocationResult(0, 0));
    assertThat(jdbc.queryForObject("SELECT reason FROM iam_token_revocation WHERE auth_identity_id = ?",
        String.class, identityId)).isEqualTo("ADMIN_ACTION");
    logs.assertNotContains(signedIn.refresh(), signedIn.access());
  }

  @Test
  void rpInitiatedLogoutEndsTheSessionAndTheLoggingOutClientsTokensOnly() {
    String subject = "subject-" + UUID.randomUUID();
    newIdentity(subject);
    String clientA = registerClient();
    String clientB = registerClient();
    BrowserSession browser = new BrowserSession();
    SignedIn a = signIn(browser, clientA, subject);
    SignedIn b = signIn(browser, clientB, subject); // single sign-on: same browser session

    HttpResponse<String> logout = browser.get(base() + "/connect/logout?id_token_hint=" + a.idToken()
        + "&client_id=" + clientA + "&post_logout_redirect_uri="
        + URLEncoder.encode(POST_LOGOUT, StandardCharsets.UTF_8) + "&state=bye");
    assertThat(logout.statusCode()).as(logout.body()).isEqualTo(302);
    assertThat(BrowserSession.location(logout)).startsWith(POST_LOGOUT).contains("state=bye");

    assertThat(signedInSessionExists(browser, clientA)).as("the IAM session is gone").isFalse();
    assertThat(refresh(a).statusCode()).as("the client's refresh token is revoked").isEqualTo(400);
    // The other client's refresh token lives on (back-channel logout is not built, plan P3).
    assertThat(refresh(b).statusCode()).isEqualTo(200);
    logs.assertLogged(Severity.NOTICE, "audit.sso.token", "sso.tokens.client_revoked identity=");
  }

  @Test
  void logoutWithAnotherClientsIdTokenHintIsRefused() {
    String subject = "subject-" + UUID.randomUUID();
    newIdentity(subject);
    BrowserSession browser = new BrowserSession();
    SignedIn a = signIn(browser, registerClient(), subject);
    String other = registerClient();

    HttpResponse<String> logout = browser.get(base() + "/connect/logout?id_token_hint=" + a.idToken()
        + "&client_id=" + other);
    assertThat(logout.statusCode()).isEqualTo(400);
    assertThat(refresh(a).statusCode()).isEqualTo(200);
  }
}
