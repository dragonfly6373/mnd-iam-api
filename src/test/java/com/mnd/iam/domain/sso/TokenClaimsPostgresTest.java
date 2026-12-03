package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.rbac.dto.ResolvedPermissions;
import com.mnd.iam.domain.rbac.service.PermissionResolutionContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import com.mnd.iam.testsupport.StubOidcProvider;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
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
 * E03-T05: the access-token claims (contract version 1), the store switch on refresh, and UserInfo, through real HTTP.
 * Claims are compared with the E02-T03 resolution, so the two cannot drift.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class TokenClaimsPostgresTest {

  private static final String REDIRECT = "http://localhost:5173/callback";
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
  @Autowired PermissionResolutionContract resolution;
  @Autowired JdbcTemplate jdbc;
  @Autowired JsonMapper json;

  private String base() {
    return "http://localhost:" + port;
  }

  // ----- fixtures -----

  private record Person(String subject, String id) {}

  private Person person() {
    String subject = "subject-" + UUID.randomUUID();
    String id = identities.provisionFederatedIdentity("stub", subject, IdentityProvenance.signIn(UPSTREAM.issuer()))
        .authIdentityId();
    return new Person(subject, id);
  }

  private void staffProfile(Person person, String first, String last) {
    jdbc.update("INSERT INTO \"user\" (id, email, first_name, last_name) VALUES (?, ?, ?, ?)", person.id(),
        person.id() + "@example.test", first, last);
  }

  private String grantInStore(Person person, String store, String... permissions) {
    String role = "role_" + UUID.randomUUID();
    jdbc.update("INSERT INTO store_role (id, store_id, code, name) VALUES (?, ?, ?, 'R')", role, store, "c-" + role);
    for (String permission : permissions) {
      jdbc.update("INSERT INTO store_role_permission (store_role_id, permission) VALUES (?, ?)", role, permission);
    }
    jdbc.update("INSERT INTO user_rbac_role (user_id, rbac_role_id, id) VALUES (?, ?, ?)", person.id(), role,
        "g_" + UUID.randomUUID());
    return role;
  }

  private String registerClient() {
    String clientId = "admin-" + UUID.randomUUID();
    clients.save(RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId(clientId)
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
        .redirectUri(REDIRECT)
        .scope("openid").scope("profile").scope("email")
        .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false).build())
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5))
            .refreshTokenTimeToLive(Duration.ofDays(7)).reuseRefreshTokens(false).build())
        .build());
    return clientId;
  }

  private String authorizationCode(String clientId, String subject, String scope, String storeId) {
    UPSTREAM.nextSubject(subject);
    BrowserSession browser = new BrowserSession();
    String url = base() + "/oauth2/authorize?response_type=code&client_id=" + clientId + "&scope="
        + URLEncoder.encode(scope, StandardCharsets.UTF_8) + "&redirect_uri="
        + URLEncoder.encode(REDIRECT, StandardCharsets.UTF_8) + "&state=s1&code_challenge=" + CHALLENGE
        + "&code_challenge_method=S256" + (storeId == null ? "" : "&store_id=" + storeId);
    browser.get(url);
    HttpResponse<String> start = browser.get(base() + "/oauth2/authorization/stub");
    HttpResponse<String> upstream = browser.get(BrowserSession.location(start));
    HttpResponse<String> callback = browser.get(BrowserSession.location(upstream));
    HttpResponse<String> resumed = browser.get(BrowserSession.location(callback));
    String redirect = BrowserSession.location(resumed);
    assertThat(redirect).startsWith(REDIRECT + "?code=");
    return Arrays.stream(URI.create(redirect).getRawQuery().split("&")).filter(p -> p.startsWith("code=")).findFirst()
        .orElseThrow().substring(5);
  }

  private HttpResponse<String> exchange(String clientId, String code) {
    return BrowserSession.postForm(base() + "/oauth2/token", "grant_type=authorization_code&client_id=" + clientId
        + "&code=" + code + "&redirect_uri=" + URLEncoder.encode(REDIRECT, StandardCharsets.UTF_8)
        + "&code_verifier=" + VERIFIER);
  }

  private HttpResponse<String> refresh(String clientId, String refreshToken, String storeId) {
    return BrowserSession.postForm(base() + "/oauth2/token", "grant_type=refresh_token&client_id=" + clientId
        + "&refresh_token=" + refreshToken + (storeId == null ? "" : "&store_id=" + storeId));
  }

  private Map<String, Object> body(HttpResponse<String> response) {
    return json.readValue(response.body(), new TypeReference<>() {});
  }

  private static JWTClaimsSet claimsOf(Map<String, Object> tokens) throws Exception {
    return SignedJWT.parse((String) tokens.get("access_token")).getJWTClaimsSet();
  }

  private Map<String, Object> signIn(String clientId, Person person, String scope, String storeId) {
    HttpResponse<String> response = exchange(clientId, authorizationCode(clientId, person.subject(), scope, storeId));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    return body(response);
  }

  // ----- tests -----

  @Test
  void anAccessTokenCarriesTheContractAndEqualsTheResolution() throws Exception {
    Person person = person();
    staffProfile(person, "Lan", "Nguyen");
    String store = "store_" + UUID.randomUUID();
    grantInStore(person, store, "order.read", "catalog.read");
    // A person with an enabled factor must pass the MFA step first (SignInMfaPostgresTest).
    String clientId = registerClient();
    // An account holder keyed like the identity's provider binding (user decision 2026-12-03, Q23).
    String holder = "holder_" + UUID.randomUUID();
    jdbc.update("INSERT INTO account_holder (id, provider_id, external_id) VALUES (?, ?, ?)", holder, "stub",
        person.subject());

    JWTClaimsSet claims = claimsOf(signIn(clientId, person, "openid profile email", null));

    assertThat(claims.getStringListClaim("account_holder")).containsExactly(holder);
    ResolvedPermissions resolved = resolution.resolve(person.id());
    assertThat(claims.getSubject()).isEqualTo(person.id());
    assertThat(claims.getClaim("claims_version")).isEqualTo(1L);
    assertThat(claims.getStringListClaim("amr")).containsExactly("fed");
    assertThat(claims.getBooleanClaim("mfa_enabled")).isFalse();
    assertThat(claims.getStringClaim("acr")).isEqualTo("urn:mnd:iam:acr:fed");
    assertThat(claims.getStringClaim("store_id")).isEqualTo(store);
    assertThat(claims.getStringListClaim("store_permissions")).containsExactlyElementsOf(resolved.inStore(store));
    assertThat(claims.getStringListClaim("platform_permissions")).containsExactlyElementsOf(resolved.platformPermissions());
    // No personal data beyond the contract.
    assertThat(claims.getClaims()).doesNotContainKeys("email", "name", "given_name", "family_name", "phone_number");
    logs.assertNotContains(person.id() + "@example.test");
  }

  @Test
  void aStoreSwitchOnRefreshReissuesTheTokenAndARefreshWithoutItReturnsToTheFirstStore() throws Exception {
    Person person = person();
    String storeA = "store_a_" + UUID.randomUUID();
    String storeB = "store_b_" + UUID.randomUUID();
    grantInStore(person, storeA, "order.read");
    grantInStore(person, storeB, "catalog.manage", "catalog.read");
    String clientId = registerClient();

    Map<String, Object> first = signIn(clientId, person, "openid", storeA);
    assertThat(claimsOf(first).getStringClaim("store_id")).isEqualTo(storeA);

    HttpResponse<String> switched = refresh(clientId, (String) first.get("refresh_token"), storeB);
    assertThat(switched.statusCode()).as(switched.body()).isEqualTo(200);
    Map<String, Object> second = body(switched);
    assertThat(claimsOf(second).getStringClaim("store_id")).isEqualTo(storeB);
    assertThat(claimsOf(second).getStringListClaim("store_permissions")).containsExactly("catalog.manage", "catalog.read");

    HttpResponse<String> back = refresh(clientId, (String) second.get("refresh_token"), null);
    assertThat(back.statusCode()).as(back.body()).isEqualTo(200);
    assertThat(claimsOf(body(back)).getStringClaim("store_id")).isEqualTo(storeA);
  }

  @Test
  void aStoreSwitchToAStoreTheIdentityDoesNotHoldIsRefusedAndWarned() throws Exception {
    Person person = person();
    String store = "store_" + UUID.randomUUID();
    grantInStore(person, store, "order.read");
    String clientId = registerClient();
    Map<String, Object> first = signIn(clientId, person, "openid", null);

    HttpResponse<String> refused = refresh(clientId, (String) first.get("refresh_token"), "store_other");

    assertThat(refused.statusCode()).isEqualTo(400);
    assertThat(body(refused)).containsEntry("error", "invalid_request");
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.sso.service.TokenClaimsService", "sso.claims.store_refused");
    logs.assertNotContains((String) first.get("refresh_token"));
  }

  @Test
  void anAuthorizationForAStoreOfAnotherPersonFailsAtTheTokenEndpoint() {
    Person person = person();
    grantInStore(person, "store_" + UUID.randomUUID(), "order.read");
    String clientId = registerClient();

    HttpResponse<String> response = exchange(clientId, authorizationCode(clientId, person.subject(), "openid", "store_not_mine"));

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(body(response)).containsEntry("error", "invalid_request");
  }

  @Test
  void aRevokedGrantDisappearsAtTheNextRefresh() throws Exception {
    Person person = person();
    String store = "store_" + UUID.randomUUID();
    String role = grantInStore(person, store, "order.read");
    grantInStore(person, "store_second_" + UUID.randomUUID(), "order.read");
    String clientId = registerClient();
    Map<String, Object> first = signIn(clientId, person, "openid", store);
    assertThat(claimsOf(first).getStringListClaim("store_permissions")).containsExactly("order.read");

    jdbc.update("UPDATE user_rbac_role SET deleted_at = now() WHERE user_id = ? AND rbac_role_id = ?", person.id(), role);
    HttpResponse<String> refreshed = refresh(clientId, (String) first.get("refresh_token"), null);

    // The store is no longer the person's: the refresh is refused instead of issuing a token without permissions.
    assertThat(refreshed.statusCode()).isEqualTo(400);
    assertThat(body(refreshed)).containsEntry("error", "invalid_request");
  }

  @Test
  void userInfoReleasesProfileClaimsByScopeAndNothingElse() throws Exception {
    Person person = person();
    staffProfile(person, "Lan", "Nguyen");
    String clientId = registerClient();

    String full = (String) signIn(clientId, person, "openid profile email", null).get("access_token");
    Map<String, Object> all = body(BrowserSession.getWith(base() + "/userinfo", "Authorization", "Bearer " + full));
    assertThat(all).containsEntry("sub", person.id()).containsEntry("name", "Lan Nguyen")
        .containsEntry("given_name", "Lan").containsEntry("family_name", "Nguyen")
        .containsEntry("email", person.id() + "@example.test")
        .doesNotContainKeys("phone_number", "store_permissions", "platform_permissions");

    String minimal = (String) signIn(clientId, person, "openid", null).get("access_token");
    Map<String, Object> onlySub = body(BrowserSession.getWith(base() + "/userinfo", "Authorization", "Bearer " + minimal));
    assertThat(onlySub).containsOnlyKeys("sub");
    logs.assertNotContains(person.id() + "@example.test", "Nguyen");
  }

  @Test
  void aCustomerWithoutAStaffProfileGetsOnlyTheSubjectFromUserInfo() throws Exception {
    Person customer = person();
    String clientId = registerClient();
    String token = (String) signIn(clientId, customer, "openid profile email", null).get("access_token");

    Map<String, Object> info = body(BrowserSession.getWith(base() + "/userinfo", "Authorization", "Bearer " + token));

    assertThat(info).containsOnlyKeys("sub");
    assertThat(claimsOf(Map.of("access_token", token)).getStringListClaim("platform_permissions")).isEmpty();
  }
}
