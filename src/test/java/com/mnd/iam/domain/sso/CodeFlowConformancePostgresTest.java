package com.mnd.iam.domain.sso;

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
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Base64;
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
 * E03-T04 conformance check of the authorization-code flow with PKCE for a public client, through
 * real HTTP: sign-in at a stubbed upstream, code, token exchange, signatures against JWKS, code
 * replay, refresh rotation, refresh-token reuse revoking the family, an unregistered redirect URI,
 * a bad code verifier, and the CORS allow-list on the token endpoint.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
    "spring.datasource.hikari.maximum-pool-size=4", "iam.cors.allowed-origins=http://localhost:5173"})
@Import(PostgresTestConfiguration.class)
class CodeFlowConformancePostgresTest {

  private static final String ISSUER = "http://localhost:8081";
  private static final String REDIRECT = "http://localhost:5173/callback";
  private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"; // RFC 7636 appendix B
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
  @Autowired com.mnd.iam.domain.sso.service.BrowserClientContract browserClients;
  @Autowired IdentityResolutionContract identities;
  @Autowired JdbcTemplate jdbc;
  @Autowired JsonMapper json;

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
        .scope("openid")
        .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false).build())
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5))
            .refreshTokenTimeToLive(Duration.ofDays(7)).reuseRefreshTokens(false).build())
        .build());
    return clientId;
  }

  private String authorizeUrl(String clientId, String redirect) {
    return base() + "/oauth2/authorize?response_type=code&client_id=" + clientId + "&scope=openid&redirect_uri="
        + URLEncoder.encode(redirect, StandardCharsets.UTF_8) + "&state=s1&code_challenge=" + CHALLENGE
        + "&code_challenge_method=S256";
  }

  /** Sign in at the upstream and return the authorization code the client's redirect URI receives. */
  private String authorizationCode(String clientId, String subject) {
    UPSTREAM.nextSubject(subject);
    BrowserSession browser = new BrowserSession();
    browser.get(authorizeUrl(clientId, REDIRECT)); // to the sign-in page, request saved
    HttpResponse<String> start = browser.get(base() + "/oauth2/authorization/stub");
    HttpResponse<String> upstream = browser.get(BrowserSession.location(start));
    HttpResponse<String> callback = browser.get(BrowserSession.location(upstream));
    HttpResponse<String> resumed = browser.get(BrowserSession.location(callback));
    String redirect = BrowserSession.location(resumed);
    assertThat(redirect).startsWith(REDIRECT + "?code=");
    String query = URI.create(redirect).getRawQuery();
    return java.util.Arrays.stream(query.split("&")).filter(p -> p.startsWith("code=")).findFirst().orElseThrow()
        .substring(5);
  }

  private HttpResponse<String> token(String body, String... headers) {
    return BrowserSession.postForm(base() + "/oauth2/token", body, headers);
  }

  private Map<String, Object> body(HttpResponse<String> response) {
    return json.readValue(response.body(), new TypeReference<>() {});
  }

  private static String exchange(String clientId, String code, String verifier) {
    return "grant_type=authorization_code&client_id=" + clientId + "&code=" + code + "&redirect_uri="
        + URLEncoder.encode(REDIRECT, StandardCharsets.UTF_8) + "&code_verifier=" + verifier;
  }

  private JWKSet jwks() throws Exception {
    return JWKSet.parse(new BrowserSession().get(base() + "/oauth2/jwks").body());
  }

  private static boolean verifies(String jwt, JWKSet keys) throws Exception {
    SignedJWT parsed = SignedJWT.parse(jwt);
    return parsed.verify(new RSASSAVerifier(((RSAKey) keys.getKeyByKeyId(parsed.getHeader().getKeyID())).toRSAPublicKey()));
  }

  @Test
  void theCodeFlowWithPkceIssuesVerifiableTokensAndRefreshRotationDetectsReuse() throws Exception {
    String subject = "subject-" + UUID.randomUUID();
    ProvisionedIdentity identity = identities.provisionFederatedIdentity("stub", subject,
        IdentityProvenance.signIn(UPSTREAM.issuer()));
    String clientId = registerClient();
    String code = authorizationCode(clientId, subject);

    // A wrong verifier fails; the code was not consumed by the failed attempt? It is: codes are single use.
    HttpResponse<String> wrong = token(exchange(clientId, code, "wrong-verifier-wrong-verifier-wrong-verifier-123"));
    assertThat(wrong.statusCode()).isEqualTo(400);
    assertThat(body(wrong)).containsEntry("error", "invalid_grant");

    String code2 = authorizationCode(clientId, subject);
    HttpResponse<String> exchanged = token(exchange(clientId, code2, VERIFIER));
    assertThat(exchanged.statusCode()).isEqualTo(200);
    Map<String, Object> tokens = body(exchanged);
    assertThat(tokens).containsKeys("access_token", "id_token", "refresh_token").containsEntry("token_type", "Bearer");

    // Tokens verify against JWKS and carry this service's claims.
    JWKSet keys = jwks();
    assertThat(verifies((String) tokens.get("access_token"), keys)).isTrue();
    assertThat(verifies((String) tokens.get("id_token"), keys)).isTrue();
    JWTClaimsSet access = SignedJWT.parse((String) tokens.get("access_token")).getJWTClaimsSet();
    assertThat(access.getIssuer()).isEqualTo(ISSUER);
    // ADR-008: with iam.sso.access-token-extra-audiences empty (the default, as in tests) the audience stays the client id alone; the configured case is TokenClaimsCustomizerTest.
    assertThat(access.getAudience()).containsExactly(clientId);
    assertThat(access.getSubject()).isEqualTo(identity.authIdentityId());
    assertThat(Duration.between(access.getIssueTime().toInstant(), access.getExpirationTime().toInstant()))
        .isEqualTo(Duration.ofMinutes(5));
    JWTClaimsSet idToken = SignedJWT.parse((String) tokens.get("id_token")).getJWTClaimsSet();
    assertThat(idToken.getAudience()).containsExactly(clientId);
    assertThat(idToken.getSubject()).isEqualTo(identity.authIdentityId());

    // Refresh tokens rotate.
    String first = (String) tokens.get("refresh_token");
    HttpResponse<String> refreshed = token("grant_type=refresh_token&client_id=" + clientId + "&refresh_token=" + first);
    assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
    String second = (String) body(refreshed).get("refresh_token");
    assertThat(second).isNotEqualTo(first);

    // Reuse of the rotated-out token is refused and revokes the family, including the new token.
    HttpResponse<String> reuse = token("grant_type=refresh_token&client_id=" + clientId + "&refresh_token=" + first);
    assertThat(reuse.statusCode()).isEqualTo(400);
    assertThat(body(reuse)).containsEntry("error", "invalid_grant");
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.sso.repository.DigestingAuthorizationService",
        "sso.refresh_token.reuse_detected");
    logs.assertLogged(Severity.NOTICE, "audit.sso.token", "sso.refresh_token.family_revoked");
    HttpResponse<String> afterRevocation = token("grant_type=refresh_token&client_id=" + clientId
        + "&refresh_token=" + second);
    assertThat(afterRevocation.statusCode()).isEqualTo(400);
    assertThat(body(afterRevocation)).containsEntry("error", "invalid_grant");
    logs.assertNotContains(first, second, (String) tokens.get("access_token"), VERIFIER);
  }


  /** User decisions 2026-12-04 (D1) and 2026-12-05 (item 11): a browser client configured for refresh tokens renews with a rotating one. */
  @Test
  void aRegisteredBrowserClientRefreshesWithoutASecretRotatesAndReuseRevokesTheFamily() throws Exception {
    String subject = "subject-" + UUID.randomUUID();
    identities.provisionFederatedIdentity("stub", subject, IdentityProvenance.signIn(UPSTREAM.issuer()));
    String clientId = "system-" + UUID.randomUUID().toString().substring(0, 12);
    browserClients.registerBrowserClient("test", clientId, "System web", java.util.List.of(REDIRECT),
        java.util.List.of(), java.util.List.of("profile"), false, true);
    HttpResponse<String> exchanged = token(exchange(clientId, authorizationCode(clientId, subject), VERIFIER));
    assertThat(exchanged.statusCode()).as(exchanged.body()).isEqualTo(200);
    String first = (String) body(exchanged).get("refresh_token");
    assertThat(first).as("a refresh token without offline_access").isNotBlank();

    HttpResponse<String> refreshed = token("grant_type=refresh_token&client_id=" + clientId + "&refresh_token=" + first);
    assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
    String second = (String) body(refreshed).get("refresh_token");
    assertThat(second).isNotBlank().isNotEqualTo(first);

    HttpResponse<String> reuse = token("grant_type=refresh_token&client_id=" + clientId + "&refresh_token=" + first);
    assertThat(reuse.statusCode()).isEqualTo(400);
    assertThat(body(reuse)).containsEntry("error", "invalid_grant");
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.sso.repository.DigestingAuthorizationService",
        "sso.refresh_token.reuse_detected");
    HttpResponse<String> afterRevocation = token("grant_type=refresh_token&client_id=" + clientId
        + "&refresh_token=" + second);
    assertThat(afterRevocation.statusCode()).isEqualTo(400);
    logs.assertNotContains(first, second);
  }


  /** User decision 2026-12-05 (batch), item 11: only a client configured for refresh tokens gets one. */
  @Test
  void aBrowserClientWithoutTheRefreshSettingGetsNoRefreshTokenAndCannotUseTheGrant() throws Exception {
    String subject = "subject-" + UUID.randomUUID();
    identities.provisionFederatedIdentity("stub", subject, IdentityProvenance.signIn(UPSTREAM.issuer()));
    String clientId = "admin-" + UUID.randomUUID().toString().substring(0, 12);
    browserClients.registerBrowserClient("test", clientId, "Admin web", java.util.List.of(REDIRECT),
        java.util.List.of(), java.util.List.of("profile"));
    HttpResponse<String> exchanged = token(exchange(clientId, authorizationCode(clientId, subject), VERIFIER));
    assertThat(exchanged.statusCode()).as(exchanged.body()).isEqualTo(200);
    assertThat(body(exchanged)).containsKeys("access_token", "id_token").doesNotContainKey("refresh_token");
    HttpResponse<String> refresh = token("grant_type=refresh_token&client_id=" + clientId + "&refresh_token=made-up");
    assertThat(refresh.statusCode()).isEqualTo(400);
    assertThat(body(refresh)).containsEntry("error", "invalid_grant");
  }

  /** Revocation ends the chain; taking the setting away makes a held token unusable. */
  @Test
  void revokingTheRefreshTokenOfAMarketStyleClientEndsTheChainAndRemovingTheSettingRefusesTheGrant() throws Exception {
    String subject = "subject-" + UUID.randomUUID();
    identities.provisionFederatedIdentity("stub", subject, IdentityProvenance.signIn(UPSTREAM.issuer()));
    String clientId = "market-" + UUID.randomUUID().toString().substring(0, 12);
    browserClients.registerBrowserClient("test", clientId, "Market web", java.util.List.of(REDIRECT),
        java.util.List.of(), java.util.List.of("profile"), true, true);
    String first = (String) body(token(exchange(clientId, authorizationCode(clientId, subject), VERIFIER)))
        .get("refresh_token");
    String second = (String) body(token("grant_type=refresh_token&client_id=" + clientId + "&refresh_token=" + first))
        .get("refresh_token");
    HttpResponse<String> revoked = BrowserSession.postForm(base() + "/oauth2/revoke",
        "token=" + second + "&token_type_hint=refresh_token&client_id=" + clientId);
    assertThat(revoked.statusCode()).isEqualTo(200);
    HttpResponse<String> after = token("grant_type=refresh_token&client_id=" + clientId + "&refresh_token=" + second);
    assertThat(after.statusCode()).isEqualTo(400);
    assertThat(body(after)).containsEntry("error", "invalid_grant");

    String again = (String) body(token(exchange(clientId, authorizationCode(clientId, subject), VERIFIER)))
        .get("refresh_token");
    browserClients.setRefreshTokens("test", clientId, false);
    HttpResponse<String> refused = token("grant_type=refresh_token&client_id=" + clientId + "&refresh_token=" + again);
    assertThat(refused.statusCode()).isEqualTo(400);
    assertThat(body(refused)).containsEntry("error", "invalid_grant");
    logs.assertNotContains(first, second, again);
  }
  @Test
  void replayingAnAuthorizationCodeFailsAndInvalidatesTheTokensIssuedFromIt() {
    String subject = "subject-" + UUID.randomUUID();
    identities.provisionFederatedIdentity("stub", subject, IdentityProvenance.signIn(UPSTREAM.issuer()));
    String clientId = registerClient();
    String code = authorizationCode(clientId, subject);
    HttpResponse<String> first = token(exchange(clientId, code, VERIFIER));
    assertThat(first.statusCode()).isEqualTo(200);
    String refresh = (String) body(first).get("refresh_token");

    HttpResponse<String> replay = token(exchange(clientId, code, VERIFIER));
    assertThat(replay.statusCode()).isEqualTo(400);
    assertThat(body(replay)).containsEntry("error", "invalid_grant");
    // RFC 6749 §4.1.2: the tokens already issued from a replayed code stop working.
    HttpResponse<String> refreshed = token("grant_type=refresh_token&client_id=" + clientId + "&refresh_token=" + refresh);
    assertThat(refreshed.statusCode()).isEqualTo(400);
    assertThat(body(refreshed)).containsEntry("error", "invalid_grant");
  }
  @Test
  void anUnregisteredRedirectUriIsRefusedWithoutARedirect() {
    String clientId = registerClient();
    HttpResponse<String> response = new BrowserSession().get(authorizeUrl(clientId, "http://localhost:5173/other"));
    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(response.headers().firstValue("Location")).isEmpty();
  }

  @Test
  void aClientThatBreaksThePolicyCannotBeRegistered() {
    org.assertj.core.api.Assertions.assertThatThrownBy(() -> clients.save(RegisteredClient
        .withId(UUID.randomUUID().toString()).clientId("bad-" + UUID.randomUUID())
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .redirectUri("http://evil.example.com/cb").scope("openid")
        .clientSettings(ClientSettings.builder().requireProofKey(true).build()).build()))
        .hasMessageContaining("client registration refused").hasMessageContaining("must use https");
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.sso.repository.DigestingRegisteredClientRepository",
        "sso.client.save.rejected");
  }

  @Test
  void corsAllowsOnlyTheConfiguredOriginsOnTheTokenEndpoint() {
    HttpResponse<String> allowed = BrowserSession.postForm(base() + "/oauth2/token", "grant_type=bad",
        "Origin", "http://localhost:5173");
    assertThat(allowed.headers().firstValue("Access-Control-Allow-Origin")).contains("http://localhost:5173");
    HttpResponse<String> denied = BrowserSession.postForm(base() + "/oauth2/token", "grant_type=bad",
        "Origin", "http://evil.example.com");
    assertThat(denied.statusCode()).isEqualTo(403);
    assertThat(denied.headers().firstValue("Access-Control-Allow-Origin")).isEmpty();
  }
}
