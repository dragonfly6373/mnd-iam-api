package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.rbac.service.StoreRoleProvisioningContract;
import com.mnd.iam.domain.sso.dto.MachineClientCredentials;
import com.mnd.iam.domain.sso.dto.RevocationReason;
import com.mnd.iam.domain.sso.service.MachineClientContract;
import com.mnd.iam.domain.sso.service.TokenRevocationContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Date;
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
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/** E03-T08 through real HTTP: chain 3 authentication, the route authorities, and the routes of E02-T01..T03 and ADR-003 D5. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
    "spring.datasource.hikari.maximum-pool-size=4", "iam.cors.allowed-origins=http://localhost:5173"})
@Import(PostgresTestConfiguration.class)
class RestApiChainPostgresTest {

  private static final String ISSUER = "http://localhost:8081";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @LocalServerPort int port;
  @Autowired JwtEncoder encoder;
  @Autowired JdbcTemplate jdbc;
  @Autowired JsonMapper json;
  @Autowired MachineClientContract machines;
  @Autowired TokenRevocationContract revocation;
  @Autowired StoreRoleProvisioningContract provisioning;

  private final HttpClient http = HttpClient.newHttpClient();

  private String base() {
    return "http://localhost:" + port;
  }

  private String identity() {
    String id = "ident_" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_identity (id) VALUES (?)", id);
    return id;
  }

  private String personToken(String identityId, Instant issuedAt, Instant expiresAt) {
    JwtClaimsSet claims = JwtClaimsSet.builder().issuer(ISSUER).subject(identityId).issuedAt(issuedAt)
        .expiresAt(expiresAt).claim("claims_version", 1L).build();
    return encoder.encode(JwtEncoderParameters.from(JwsHeader.with(SignatureAlgorithm.RS256).build(), claims))
        .getTokenValue();
  }

  private String personToken(String identityId) {
    Instant now = Instant.now().minusSeconds(5);
    return personToken(identityId, now, now.plusSeconds(300));
  }

  private String machineToken(MachineClientCredentials client, String scope) throws Exception {
    String basic = Base64.getEncoder().encodeToString((client.clientId() + ":" + client.clientSecret()).getBytes());
    HttpResponse<String> response = BrowserSession.postForm(base() + "/oauth2/token",
        "grant_type=client_credentials&scope=" + scope, "Authorization", "Basic " + basic);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    Map<String, Object> body = json.readValue(response.body(), new TypeReference<>() {});
    return (String) body.get("access_token");
  }

  private HttpResponse<String> call(String method, String path, String token, String body, String... headers) {
    try {
      HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base() + path))
          .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
      if (token != null) {
        request.header("Authorization", "Bearer " + token);
      }
      if (body != null) {
        request.header("Content-Type", "application/json");
      }
      for (int i = 0; i < headers.length; i += 2) {
        request.header(headers[i], headers[i + 1]);
      }
      return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private Map<String, Object> body(HttpResponse<String> response) {
    return json.readValue(response.body(), new TypeReference<>() {});
  }

  @Test
  void noCredentialIsA401WithTheEnvelopeAndABearerChallenge() {
    HttpResponse<String> response = call("GET", "/iam/me", null, null);
    assertThat(response.statusCode()).isEqualTo(401);
    assertThat(response.headers().firstValue("WWW-Authenticate")).contains("Bearer");
    assertThat(body(response)).containsKeys("data", "errors");
    logs.assertLogged(Severity.INFO, "com.mnd.iam.domain.sso.config.RestApiSecurityConfiguration",
        "sso.rest.request.unauthenticated status=401");
  }

  @Test
  void aBadTokenIsA401AndAWarning() throws Exception {
    String identity = identity();
    String good = personToken(identity);
    Instant now = Instant.now();

    // Signed by a key this service never published.
    RSAKey foreign = new RSAKeyGenerator(2048).keyID("foreign").generate();
    SignedJWT forged = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("foreign").type(JOSEObjectType.JWT).build(),
        new JWTClaimsSet.Builder().issuer(ISSUER).subject(identity).issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(300))).claim("claims_version", 1L).build());
    forged.sign(new RSASSASigner(foreign));

    String[] bad = {
        "not-a-jwt",
        good.substring(0, good.length() - 4) + "AAAA", // damaged signature
        forged.serialize(),
        personToken(identity, now.minusSeconds(900), now.minusSeconds(600)), // expired
        // another issuer, correctly signed by this service's key (the issuer claim is wrong)
        encoder.encode(JwtEncoderParameters.from(JwsHeader.with(SignatureAlgorithm.RS256).build(),
            JwtClaimsSet.builder().issuer("https://other.example.com").subject(identity).issuedAt(now)
                .expiresAt(now.plusSeconds(300)).claim("claims_version", 1L).build())).getTokenValue(),
        // an ID token (no claims_version) must not work as a bearer credential
        encoder.encode(JwtEncoderParameters.from(JwsHeader.with(SignatureAlgorithm.RS256).build(),
            JwtClaimsSet.builder().issuer(ISSUER).subject(identity).issuedAt(now).expiresAt(now.plusSeconds(300))
                .audience(java.util.List.of("market")).build())).getTokenValue()};
    for (String token : bad) {
      HttpResponse<String> response = call("GET", "/iam/me", token, null);
      assertThat(response.statusCode()).as(token.substring(0, Math.min(12, token.length()))).isEqualTo(401);
      assertThat(response.headers().firstValue("WWW-Authenticate").orElse("")).contains("invalid_token");
    }
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.sso.config.RestApiSecurityConfiguration",
        "sso.rest.request.unauthenticated status=401 method=GET path=/iam/me reason=invalidToken");
    logs.assertNotContains(good, forged.serialize());
  }

  @Test
  void aPersonReadsItsOwnIdentityAndPermissions() {
    String store = "store_" + UUID.randomUUID();
    String owner = identity();
    provisioning.provisionDefaultRoles(store, owner, OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1));

    HttpResponse<String> response = call("GET", "/iam/me", personToken(owner), null);

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    Map<String, Object> data = (Map<String, Object>) body(response).get("data");
    assertThat(data).containsEntry("authIdentityId", owner).containsEntry("mfaEnabled", false)
        .containsEntry("phoneVerified", false);
    assertThat(data.get("userId")).isNull();
    assertThat((java.util.List<Map<String, Object>>) data.get("stores")).anySatisfy(entry -> {
      assertThat(entry).containsEntry("storeId", store);
      assertThat((java.util.List<String>) entry.get("permissions")).contains("store.roles.manage");
    });
    assertThat(data.get("platformPermissions")).isEqualTo(java.util.List.of());
  }

  @Test
  void theSystemAliasOfMeServesTheSameBodyAndRules() throws Exception {
    String owner = identity();
    String token = personToken(owner);
    HttpResponse<String> plain = call("GET", "/iam/me", token, null);
    HttpResponse<String> alias = call("GET", "/system/iam/me", token, null);

    assertThat(alias.statusCode()).as(alias.body()).isEqualTo(200);
    assertThat(body(alias)).isEqualTo(body(plain));
    assertThat(call("GET", "/system/iam/me", null, null).statusCode()).isEqualTo(401);
    MachineClientCredentials storeApi = machines.registerServiceClient("test", "store-api-" + UUID.randomUUID(),
        Set.of(MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE));
    assertThat(call("GET", "/system/iam/me", machineToken(storeApi, MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE),
        null).statusCode()).isEqualTo(403);
  }

  @Test
  void storeRoleRoutesDelegateToTheServiceThatChecksPermissions() {
    String store = "store_" + UUID.randomUUID();
    String owner = identity();
    provisioning.provisionDefaultRoles(store, owner, OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1));

    HttpResponse<String> list = call("GET", "/iam/stores/" + store + "/roles", personToken(owner), null);
    assertThat(list.statusCode()).as(list.body()).isEqualTo(200);
    assertThat(list.body()).contains("owner");

    HttpResponse<String> created = call("POST", "/iam/stores/" + store + "/roles", personToken(owner),
        "{\"code\":\"cashier\",\"name\":\"Cashier\",\"description\":\"d\",\"permissions\":[\"order.read\"]}");
    assertThat(created.statusCode()).as(created.body()).isEqualTo(201);

    // A person with no permission in the store: 403 from the service, before any lookup.
    HttpResponse<String> denied = call("GET", "/iam/stores/" + store + "/roles", personToken(identity()), null);
    assertThat(denied.statusCode()).isEqualTo(403);
    assertThat(body(denied)).containsKey("errors");
  }

  @Test
  void platformRoleRoutesNeedThePlatformPermission() {
    HttpResponse<String> list = call("GET", "/system/iam/platform-roles", personToken(identity()), null);
    assertThat(list.statusCode()).isEqualTo(403);
    HttpResponse<String> grant = call("POST", "/system/iam/platform-roles/some-role/assignments",
        personToken(identity()), "{\"userId\":\"someone\"}", "X-Step-Up-Token", "proof");
    assertThat(grant.statusCode()).isEqualTo(403);
  }

  @Test
  void theStoreDirectoryPushNeedsTheMachineTokenWithItsScope() throws Exception {
    MachineClientCredentials storeApi = machines.registerServiceClient("test", "store-api-" + UUID.randomUUID(),
        Set.of(MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE));
    MachineClientCredentials other = machines.registerServiceClient("test", "other-" + UUID.randomUUID(),
        Set.of("a.read"));
    String store = "store_" + UUID.randomUUID();
    String payload = "{\"status\":\"active\",\"changedAt\":\"" + OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1) + "\"}";
    String path = "/system/store-directory/" + store;

    HttpResponse<String> pushed = call("PUT", path, machineToken(storeApi, MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE),
        payload);
    assertThat(pushed.statusCode()).as(pushed.body()).isEqualTo(200);
    assertThat(pushed.body()).contains("REGISTERED");
    HttpResponse<String> replay = call("PUT", path, machineToken(storeApi, MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE),
        payload);
    assertThat(replay.statusCode()).isEqualTo(200);
    assertThat(replay.body()).doesNotContain("REGISTERED");

    assertThat(call("PUT", path, machineToken(other, "a.read"), payload).statusCode()).as("no scope").isEqualTo(403);
    assertThat(call("PUT", path, personToken(identity()), payload).statusCode()).as("a person").isEqualTo(403);
    assertThat(call("PUT", path, null, payload).statusCode()).isEqualTo(401);
    assertThat(call("PUT", path, machineToken(storeApi, MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE),
        "{\"status\":\"gone\",\"changedAt\":\"2026-12-02T10:00:00Z\"}").statusCode()).isEqualTo(400);
    // A machine token is not a person: it cannot call the person routes.
    assertThat(call("GET", "/iam/me", machineToken(storeApi, MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE), null)
        .statusCode()).isEqualTo(403);
  }

  @Test
  void theStorePushWithAnOwnerMakesTheFirstOwnerWithoutAnyOtherStep() throws Exception {
    MachineClientCredentials storeApi = machines.registerServiceClient("test", "store-api-" + UUID.randomUUID(),
        Set.of(MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE));
    String token = machineToken(storeApi, MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE);
    String store = "store_" + UUID.randomUUID();
    String owner = identity();
    String at = OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1).toString();
    String path = "/system/store-directory/" + store;

    HttpResponse<String> unknown = call("PUT", path, token,
        "{\"status\":\"active\",\"changedAt\":\"" + at + "\",\"ownerIdentityId\":\"nobody-" + UUID.randomUUID() + "\"}");
    assertThat(unknown.statusCode()).as(unknown.body()).isEqualTo(404);

    HttpResponse<String> pushed = call("PUT", path, token,
        "{\"status\":\"active\",\"changedAt\":\"" + at + "\",\"ownerIdentityId\":\"" + owner + "\"}");
    assertThat(pushed.statusCode()).as(pushed.body()).isEqualTo(200);
    assertThat(pushed.body()).contains("REGISTERED").contains("\"ownerGranted\":true");
    assertThat(call("GET", "/iam/stores/" + store + "/roles", personToken(owner), null).statusCode())
        .as("the owner now manages the store roles").isEqualTo(200);
  }

  @Test
  void aPersonTokenIssuedBeforeARevocationIsRefused() {
    String identity = identity();
    String token = personToken(identity);
    assertThat(call("GET", "/iam/me", token, null).statusCode()).isEqualTo(200);

    revocation.revokeAllForIdentity(identity, RevocationReason.CREDENTIAL_CHANGED);

    assertThat(call("GET", "/iam/me", token, null).statusCode()).isEqualTo(401);
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.sso.config.RestApiJwt", "sso.rest.token.rejected reason=revoked");
  }

  @Test
  void pathsWithoutARuleAreDeniedAndDoNotLeakAcrossChains() {
    String token = personToken(identity());
    assertThat(call("GET", "/keys", token, null).statusCode()).isEqualTo(403);
    assertThat(call("POST", "/invites/accept", token, "{}").statusCode()).isEqualTo(403);
    assertThat(call("POST", "/auth/login", token, "{}").statusCode()).isEqualTo(403);
    assertThat(call("GET", "/system/anything", token, null).statusCode()).isEqualTo(403);
    assertThat(call("GET", "/keys", null, null).statusCode()).isEqualTo(401);
    // A path outside every chain prefix is the last chain's 401.
    assertThat(call("GET", "/unmapped", token, null).statusCode()).isEqualTo(401);
  }

  @Test
  void corsPreflightIsAnsweredForListedOriginsOnly() {
    HttpResponse<String> allowed = call("OPTIONS", "/iam/me", null, null, "Origin", "http://localhost:5173",
        "Access-Control-Request-Method", "GET", "Access-Control-Request-Headers", "authorization");
    assertThat(allowed.statusCode()).isEqualTo(200);
    assertThat(allowed.headers().firstValue("Access-Control-Allow-Origin")).contains("http://localhost:5173");
    assertThat(allowed.headers().firstValue("Access-Control-Allow-Credentials")).isEmpty();
    HttpResponse<String> denied = call("OPTIONS", "/iam/me", null, null, "Origin", "http://evil.example.com",
        "Access-Control-Request-Method", "GET");
    assertThat(denied.statusCode()).isEqualTo(403);
  }
}
