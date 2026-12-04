package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.sso.service.MachineClientContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * E03-T10 / E03-T11 (ADR-006): the Zalo Mini App token exchange and the location route through real HTTP, with the dev
 * adapter (tokens {@code dev-zalo:<id>}, {@code dev-loc:<lat>,<lng>}). Real Zalo calls: SKIPPED: host-only (needs Zalo
 * Mini App credentials).
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
    "iam.zalo-mini-app.enabled=true", "iam.zalo-mini-app.dev-stub.enabled=true", "iam.self-registration.enabled=true",
    "spring.datasource.hikari.maximum-pool-size=4"})
@Import(PostgresTestConfiguration.class)
class ZaloTokenExchangePostgresTest {

  private static final String TYPE = "urn:mnd:iam:token-type:zalo-mini-app-access-token";
  private static final String GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @LocalServerPort int port;
  @Autowired MachineClientContract machines;
  @Autowired com.mnd.iam.domain.sso.service.BrowserClientContract browserClients;
  @Autowired JsonMapper json;
  @Autowired JdbcTemplate jdbc;

  private String miniAppClient() {
    String clientId = "mini-" + UUID.randomUUID().toString().substring(0, 12);
    machines.registerMiniAppClient("test", clientId);
    return clientId;
  }

  private HttpResponse<String> exchange(String clientId, String zaloToken) {
    return BrowserSession.postForm("http://localhost:" + port + "/oauth2/token", "grant_type=" + enc(GRANT)
        + "&subject_token=" + enc(zaloToken) + "&subject_token_type=" + enc(TYPE) + "&client_id=" + clientId);
  }

  private HttpResponse<String> exchange(String clientId, String zaloToken, String phoneToken) {
    return BrowserSession.postForm("http://localhost:" + port + "/oauth2/token", "grant_type=" + enc(GRANT)
        + "&subject_token=" + enc(zaloToken) + "&subject_token_type=" + enc(TYPE) + "&client_id=" + clientId
        + "&phone_token=" + enc(phoneToken));
  }

  private static String mobile() {
    return "09" + String.format("%08d", java.util.concurrent.ThreadLocalRandom.current().nextInt(100_000_000));
  }

  private static String e164(String local) {
    return "+84" + local.substring(1);
  }

  private String identityOf(HttpResponse<String> response) throws Exception {
    return SignedJWT.parse((String) body(response).get("access_token")).getJWTClaimsSet().getSubject();
  }

  private long accountPhones(String identityId, String phone) {
    return jdbc.queryForObject("SELECT count(*) FROM auth_verification WHERE auth_identity_id = ? AND entity_id = ? "
        + "AND entity_type = 'phone' AND verified_at IS NOT NULL AND deleted_at IS NULL", Long.class, identityId, phone);
  }

  @Test
  void aMiniAppClientWithSelfRegistrationOffRefusesAnUnknownPersonButNotAKnownOne() throws Exception {
    String client = miniAppClient();
    browserClients.setSelfRegistration("test", client, false);
    String zalo = "zu-" + UUID.randomUUID();
    HttpResponse<String> refused = exchange(client, "dev-zalo:" + zalo);
    assertThat(refused.statusCode()).as(refused.body()).isEqualTo(400);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM provider_identity WHERE entity_id = ? AND provider = 'zalo_mini_app'",
        Long.class, zalo)).isZero();
    logs.assertLogged(Severity.WARNING, "audit.authentication.login", "auth.login.failed provider=zalo_mini_app reason=unknownIdentity detail=clientNotAllowedToRegister clientId=" + client);
    logs.assertNotContains(zalo);

    // The same person, registered through a buyer client, signs in through the one that does not allow registration.
    String buyer = miniAppClient();
    assertThat(exchange(buyer, "dev-zalo:" + zalo).statusCode()).isEqualTo(200);
    assertThat(exchange(client, "dev-zalo:" + zalo).statusCode()).isEqualTo(200);
  }

  @Test
  void aMiniAppPhoneIsRecordedAsVerifiedWithoutAnSmsCodeAndAnswersNoLink() throws Exception {
    String client = miniAppClient();
    String local = mobile();
    HttpResponse<String> response = exchange(client, "dev-zalo:zu-" + UUID.randomUUID(), "dev-phone:" + local);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    assertThat(body(response).get("accountLinkAvailable")).isEqualTo(false);
    String identity = identityOf(response);
    assertThat(accountPhones(identity, e164(local))).isEqualTo(1);
    assertThat(jdbc.queryForObject("SELECT code_provider FROM auth_verification WHERE auth_identity_id = ?", String.class,
        identity)).isEqualTo("zalo_mini_app");
    logs.assertLogged(Severity.NOTICE, "audit.mfa.phone", "phone.verified identity=");
    logs.assertNotContains(local, e164(local), "dev-phone:");

    // The same phone again is the account phone already: nothing new, still no link.
    HttpResponse<String> again = exchange(client, "dev-zalo:" + jdbc.queryForObject(
        "SELECT entity_id FROM provider_identity WHERE auth_identity_id = ?", String.class, identity), "dev-phone:" + local);
    assertThat(body(again).get("accountLinkAvailable")).isEqualTo(false);
    assertThat(accountPhones(identity, e164(local))).isEqualTo(1);
  }

  @Test
  void aPhoneAnotherAccountHoldsIsNotRecordedAndOffersTheLink() throws Exception {
    String client = miniAppClient();
    String local = mobile();
    String holder = identityOf(exchange(client, "dev-zalo:zu-" + UUID.randomUUID(), "dev-phone:" + local));
    HttpResponse<String> second = exchange(client, "dev-zalo:zu-" + UUID.randomUUID(), "dev-phone:" + local);
    assertThat(second.statusCode()).as(second.body()).isEqualTo(200);
    assertThat(body(second).get("accountLinkAvailable")).isEqualTo(true);
    String other = identityOf(second);
    assertThat(other).isNotEqualTo(holder);
    assertThat(accountPhones(other, e164(local))).isZero();
    assertThat(accountPhones(holder, e164(local))).isEqualTo(1);
  }

  @Test
  void aDifferentPhoneNeverReplacesTheAccountPhone() throws Exception {
    String client = miniAppClient();
    String zalo = "zu-" + UUID.randomUUID();
    String first = mobile();
    String identity = identityOf(exchange(client, "dev-zalo:" + zalo, "dev-phone:" + first));
    HttpResponse<String> second = exchange(client, "dev-zalo:" + zalo, "dev-phone:" + mobile());
    assertThat(body(second).get("accountLinkAvailable")).isEqualTo(false);
    assertThat(accountPhones(identity, e164(first))).isEqualTo(1);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_verification WHERE auth_identity_id = ? AND deleted_at IS NULL",
        Long.class, identity)).isEqualTo(1);
  }

  @Test
  void anInvalidPhoneTokenFailsTheRequestAndWritesNothing() {
    String client = miniAppClient();
    String zalo = "zu-" + UUID.randomUUID();
    HttpResponse<String> bad = exchange(client, "dev-zalo:" + zalo, "not-a-phone-token-value");
    assertThat(bad.statusCode()).isEqualTo(400);
    assertThat(body(bad).get("error")).isEqualTo("invalid_request");
    HttpResponse<String> notAMobile = exchange(client, "dev-zalo:" + zalo, "dev-phone:0241234567");
    assertThat(notAMobile.statusCode()).isEqualTo(400);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM provider_identity WHERE provider = 'zalo_mini_app' AND entity_id = ?",
        Long.class, zalo)).as("no identity was created").isZero();
    logs.assertLogged(Severity.WARNING, "audit.authentication.login", "auth.login.failed provider=zalo_mini_app reason=invalidPhoneToken");
    logs.assertNotContains("not-a-phone-token-value");
    assertThat(exchange(client, "dev-zalo:" + zalo, "dev-phone-down").statusCode()).isEqualTo(503);
  }

  @Test
  void withoutAPhoneTokenTheAnswerHasNoLinkField() {
    HttpResponse<String> response = exchange(miniAppClient(), "dev-zalo:zu-" + UUID.randomUUID());
    assertThat(body(response)).doesNotContainKey("accountLinkAvailable");
  }

  private static String enc(String value) {
    return java.net.URLEncoder.encode(value, StandardCharsets.UTF_8);
  }

  private Map<String, Object> body(HttpResponse<String> response) {
    return json.readValue(response.body(), new TypeReference<>() {});
  }

  @Test
  void aZaloTokenBecomesAnIamAccessTokenForThePersonWithNoRefreshToken() throws Exception {
    String client = miniAppClient();
    String zaloUser = "zu-" + UUID.randomUUID();

    HttpResponse<String> response = exchange(client, "dev-zalo:" + zaloUser);

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    Map<String, Object> tokens = body(response);
    assertThat(tokens).doesNotContainKey("refresh_token");
    assertThat(tokens.get("token_type")).isEqualTo("Bearer");
    assertThat(tokens.get("issued_token_type")).isEqualTo("urn:ietf:params:oauth:token-type:access_token");
    assertThat(((Number) tokens.get("expires_in")).longValue()).isBetween(800L, 900L);
    JWTClaimsSet claims = SignedJWT.parse((String) tokens.get("access_token")).getJWTClaimsSet();
    String identityId = claims.getSubject();
    assertThat(identityId).isNotEqualTo(zaloUser);
    assertThat(claims.getStringListClaim("amr")).containsExactly("zalo");
    assertThat(claims.getClaim("claims_version")).isNotNull();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM provider_identity WHERE provider = 'zalo_mini_app' "
        + "AND entity_id = ? AND auth_identity_id = ?", Integer.class, zaloUser, identityId)).isEqualTo(1);
    logs.assertLogged(Severity.NOTICE, "audit.authentication.login", "auth.login.succeeded provider=zalo_mini_app");
    logs.assertNotContains(zaloUser, "dev-zalo:");

    // A second exchange is the same identity (renewal, ADR-068 D5): no new identity.
    HttpResponse<String> again = exchange(client, "dev-zalo:" + zaloUser);
    assertThat(SignedJWT.parse((String) body(again).get("access_token")).getJWTClaimsSet().getSubject())
        .isEqualTo(identityId);
  }

  @Test
  void theIssuedTokenWorksOnTheRestChain() throws Exception {
    String client = miniAppClient();
    HttpResponse<String> response = exchange(client, "dev-zalo:zu-" + UUID.randomUUID());
    String access = (String) body(response).get("access_token");

    HttpResponse<String> me = BrowserSession.getWith("http://localhost:" + port + "/iam/me", "Authorization", "Bearer " + access);

    assertThat(me.statusCode()).as(me.body()).isEqualTo(200);
  }

  @Test
  void aTokenZaloRefusesIsInvalidGrantAndLogsNoToken() {
    String client = miniAppClient();

    HttpResponse<String> response = exchange(client, "not-a-dev-token-secret-value");

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(body(response).get("error")).isEqualTo("invalid_grant");
    logs.assertLogged(Severity.WARNING, "audit.authentication.login", "auth.login.failed provider=zalo_mini_app reason=invalidZaloToken");
    logs.assertNotContains("not-a-dev-token-secret-value");
  }

  @Test
  void anUnreachableZaloIsTemporarilyUnavailable() {
    String client = miniAppClient();

    HttpResponse<String> response = exchange(client, "dev-zalo-down");

    assertThat(response.statusCode()).isEqualTo(503);
    assertThat(body(response).get("error")).isEqualTo("temporarily_unavailable");
  }

  @Test
  void anotherSubjectTokenTypeAndOtherClientsAreRefused() {
    String client = miniAppClient();
    HttpResponse<String> wrongType = BrowserSession.postForm("http://localhost:" + port + "/oauth2/token",
        "grant_type=" + enc(GRANT) + "&subject_token=dev-zalo:x&subject_token_type="
            + enc("urn:ietf:params:oauth:token-type:access_token") + "&client_id=" + client);
    assertThat(wrongType.statusCode()).isEqualTo(400);
    assertThat(body(wrongType).get("error")).isEqualTo("invalid_request");

    assertThat(exchange("no-such-client-" + UUID.randomUUID(), "dev-zalo:x").statusCode()).isEqualTo(401);

    // A machine client (client credentials, with a secret) has no token-exchange grant.
    var credentials = machines.registerServiceClient("test", "svc-" + UUID.randomUUID().toString().substring(0, 12),
        Set.of(MachineClientContract.SCOPE_STEP_UP_CONSUME));
    String basic = Base64.getEncoder().encodeToString(
        (credentials.clientId() + ":" + credentials.clientSecret()).getBytes(StandardCharsets.UTF_8));
    HttpResponse<String> machine = BrowserSession.postForm("http://localhost:" + port + "/oauth2/token",
        "grant_type=" + enc(GRANT) + "&subject_token=dev-zalo:x&subject_token_type=" + enc(TYPE), "Authorization", "Basic " + basic);
    assertThat(machine.statusCode()).isEqualTo(400);
    assertThat(body(machine).get("error")).isEqualTo("unauthorized_client");
  }

  @Test
  void anIdentityWithAnEnabledTotpFactorIsRefusedBecauseMfaCannotBeAnswered() throws Exception {
    String client = miniAppClient();
    String zaloUser = "zu-" + UUID.randomUUID();
    String identityId = SignedJWT.parse((String) body(exchange(client, "dev-zalo:" + zaloUser)).get("access_token"))
        .getJWTClaimsSet().getSubject();
    jdbc.update("INSERT INTO auth_mfa_factor (id, auth_identity_id, provider, status) VALUES (?, ?, 'totp', 'enabled')",
        "mfa_" + UUID.randomUUID(), identityId);

    HttpResponse<String> response = exchange(client, "dev-zalo:" + zaloUser);

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(body(response).get("error")).isEqualTo("invalid_grant");
    logs.assertLogged(Severity.WARNING, "audit.authentication.login", "auth.login.failed provider=zalo_mini_app reason=mfaRequired");
  }

  @Test
  void theLocationRouteAnswersCoordinatesToAScopedMachineAndRefusesOthers() throws Exception {
    var credentials = machines.registerServiceClient("test", "loc-" + UUID.randomUUID().toString().substring(0, 12),
        Set.of(MachineClientContract.SCOPE_ZALO_LOCATION_RESOLVE));
    String basic = Base64.getEncoder().encodeToString(
        (credentials.clientId() + ":" + credentials.clientSecret()).getBytes(StandardCharsets.UTF_8));
    String token = (String) body(BrowserSession.postForm("http://localhost:" + port + "/oauth2/token",
        "grant_type=client_credentials&scope=" + MachineClientContract.SCOPE_ZALO_LOCATION_RESOLVE, "Authorization",
        "Basic " + basic)).get("access_token");

    HttpResponse<String> ok = post(token, "{\"zaloAccessToken\":\"dev-zalo:u\",\"locationToken\":\"dev-loc:21.0285,105.8542\"}");
    assertThat(ok.statusCode()).as(ok.body()).isEqualTo(200);
    assertThat(ok.body()).contains("21.0285").contains("105.8542");
    logs.assertNotContains("21.0285", "105.8542", "dev-loc:");

    assertThat(post(token, "{\"zaloAccessToken\":\"dev-zalo:u\",\"locationToken\":\"dev-loc:999,1\"}").statusCode()).isEqualTo(400);
    assertThat(post(token, "{\"zaloAccessToken\":\"dev-zalo:u\"}").statusCode()).isEqualTo(400);
    HttpResponse<String> down = post(token, "{\"zaloAccessToken\":\"dev-zalo:u\",\"locationToken\":\"dev-loc-down\"}");
    assertThat(down.statusCode()).isEqualTo(503);
    assertThat(down.body()).contains("locationUnavailable");
    assertThat(post(null, "{}").statusCode()).isEqualTo(401);

    // A machine without the scope is refused by the chain.
    var other = machines.registerServiceClient("test", "oth-" + UUID.randomUUID().toString().substring(0, 12),
        Set.of(MachineClientContract.SCOPE_STEP_UP_CONSUME));
    String otherBasic = Base64.getEncoder().encodeToString(
        (other.clientId() + ":" + other.clientSecret()).getBytes(StandardCharsets.UTF_8));
    String otherToken = (String) body(BrowserSession.postForm("http://localhost:" + port + "/oauth2/token",
        "grant_type=client_credentials&scope=" + MachineClientContract.SCOPE_STEP_UP_CONSUME, "Authorization",
        "Basic " + otherBasic)).get("access_token");
    assertThat(post(otherToken, "{\"zaloAccessToken\":\"dev-zalo:u\",\"locationToken\":\"dev-loc:1,1\"}").statusCode()).isEqualTo(403);
  }

  private HttpResponse<String> post(String token, String json) throws Exception {
    java.net.http.HttpRequest.Builder request = java.net.http.HttpRequest.newBuilder(
        java.net.URI.create("http://localhost:" + port + "/system/zalo-mini-app/location"))
        .header("Content-Type", "application/json").POST(java.net.http.HttpRequest.BodyPublishers.ofString(json));
    if (token != null) {
      request.header("Authorization", "Bearer " + token);
    }
    return java.net.http.HttpClient.newHttpClient().send(request.build(), java.net.http.HttpResponse.BodyHandlers.ofString());
  }
}
