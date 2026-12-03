package com.mnd.iam.domain.authentication;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.mfa.service.DevOtpSink;
import com.mnd.iam.domain.sso.service.MachineClientContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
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
 * E04-T07 (store-api ADR-049 D4, ADR-071; user decision 2026-12-03, Q15): the Mini App identity link through real HTTP with
 * the dev Zalo adapter and the dev OTP sink. Real Zalo and real ZNS delivery: SKIPPED: host-only (credentials).
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
    "iam.zalo-mini-app.enabled=true", "iam.zalo-mini-app.dev-stub.enabled=true", "iam.self-registration.enabled=true",
    "spring.datasource.hikari.maximum-pool-size=4"})
@Import(PostgresTestConfiguration.class)
class MiniAppIdentityLinkPostgresTest {

  private static final String TYPE = "urn:mnd:iam:token-type:zalo-mini-app-access-token";
  private static final String GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @LocalServerPort int port;
  @Autowired MachineClientContract machines;
  @Autowired JsonMapper json;
  @Autowired JdbcTemplate jdbc;
  @Autowired DevOtpSink sink;

  private String client;

  private String client() {
    if (client == null) {
      client = "mini-" + UUID.randomUUID().toString().substring(0, 12);
      machines.registerMiniAppClient("test", client);
    }
    return client;
  }

  private static String enc(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }

  private static String mobile() {
    return "09" + String.format("%08d", ThreadLocalRandom.current().nextInt(100_000_000));
  }

  private static String e164(String local) {
    return "+84" + local.substring(1);
  }

  private record Session(String identityId, String token, String zaloToken, String local) {}

  /** A Mini App sign-in whose phone another account holds. */
  private Session miniAppSignIn(String local) throws Exception {
    String zalo = "dev-zalo:zu-" + UUID.randomUUID();
    HttpResponse<String> response = BrowserSession.postForm("http://localhost:" + port + "/oauth2/token",
        "grant_type=" + enc(GRANT) + "&subject_token=" + enc(zalo) + "&subject_token_type=" + enc(TYPE) + "&client_id="
            + client() + "&phone_token=" + enc("dev-phone:" + local));
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    String token = (String) body(response).get("access_token");
    return new Session(SignedJWT.parse(token).getJWTClaimsSet().getSubject(), token, zalo, local);
  }

  /** An existing account (an oidc sign-in) with a verified account phone. */
  private String holder(String local) {
    String id = "ident_" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_identity (id) VALUES (?)", id);
    jdbc.update("INSERT INTO provider_identity (id, entity_id, provider, auth_identity_id) VALUES (?, ?, 'oidc', ?)",
        UUID.randomUUID().toString(), "sub-" + UUID.randomUUID(), id);
    jdbc.update("INSERT INTO auth_verification (id, auth_identity_id, entity_id, entity_type, code_provider, verified_at, "
        + "requested_at) VALUES (?, ?, ?, 'phone', 'zalo_zns', now(), now())", UUID.randomUUID().toString(), id, e164(local));
    return id;
  }

  private HttpResponse<String> post(String path, String token, String json) {
    try {
      return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
          .header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
          .POST(HttpRequest.BodyPublishers.ofString(json)).build(), HttpResponse.BodyHandlers.ofString());
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private HttpResponse<String> requestLink(Session session, String phoneToken) {
    return post("/auth/identity-link", session.token(),
        "{\"zaloAccessToken\":\"" + session.zaloToken() + "\",\"phoneToken\":\"" + phoneToken + "\"}");
  }

  private Map<String, Object> body(HttpResponse<String> response) {
    return json.readValue(response.body(), new TypeReference<>() {});
  }

  @SuppressWarnings("unchecked")
  private String challengeOf(HttpResponse<String> response) {
    return (String) ((Map<String, Object>) body(response).get("data")).get("challengeId");
  }

  @Test
  void aLinkMovesTheZaloSignInToTheExistingAccountAndRetiresTheZaloOnlyIdentity() throws Exception {
    String local = mobile();
    String holder = holder(local);
    Session zalo = miniAppSignIn(local);
    assertThat(zalo.identityId()).isNotEqualTo(holder);

    HttpResponse<String> requested = requestLink(zalo, "dev-phone:" + local);
    assertThat(requested.statusCode()).as(requested.body()).isEqualTo(200);
    assertThat(requested.body()).doesNotContain(holder).doesNotContain(local);
    String code = sink.lastCode(e164(local));

    HttpResponse<String> wrong = post("/auth/identity-link/completion", zalo.token(),
        "{\"challengeId\":\"" + challengeOf(requested) + "\",\"code\":\"" + ("000000".equals(code) ? "111111" : "000000") + "\"}");
    assertThat(wrong.statusCode()).isGreaterThanOrEqualTo(400);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM provider_identity WHERE auth_identity_id = ? AND provider = 'zalo_mini_app'",
        Long.class, holder)).as("a wrong code links nothing").isZero();

    HttpResponse<String> done = post("/auth/identity-link/completion", zalo.token(),
        "{\"challengeId\":\"" + challengeOf(requested) + "\",\"code\":\"" + code + "\"}");
    assertThat(done.statusCode()).as(done.body()).isEqualTo(200);
    assertThat(done.body()).contains("\"linked\":true");

    assertThat(jdbc.queryForObject("SELECT count(*) FROM provider_identity WHERE auth_identity_id = ? AND provider = 'zalo_mini_app' "
        + "AND deleted_at IS NULL", Long.class, holder)).isEqualTo(1);
    assertThat(jdbc.queryForObject("SELECT deleted_at IS NOT NULL FROM auth_identity WHERE id = ?", Boolean.class,
        zalo.identityId())).isTrue();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_step_up_proof WHERE auth_identity_id = ? AND action = 'IDENTITY_LINK' "
        + "AND consumed_at IS NOT NULL", Long.class, zalo.identityId())).isEqualTo(1);
    // The old token is revoked; a fresh exchange now signs in as the existing account.
    assertThat(post("/auth/identity-link", zalo.token(), "{}").statusCode()).isEqualTo(401);
    Session again = miniAppSignInAs(zalo.zaloToken());
    assertThat(again.identityId()).isEqualTo(holder);
    logs.assertLogged(Severity.NOTICE, "audit.authentication.identity_link", "identity_link.completed");
    logs.assertLogged(Severity.NOTICE, "audit.identity.link", "identity.link.moved");
    logs.assertNotContains(local, e164(local), code, zalo.zaloToken());
  }

  private Session miniAppSignInAs(String zaloToken) throws Exception {
    HttpResponse<String> response = BrowserSession.postForm("http://localhost:" + port + "/oauth2/token",
        "grant_type=" + enc(GRANT) + "&subject_token=" + enc(zaloToken) + "&subject_token_type=" + enc(TYPE) + "&client_id="
            + client());
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    String token = (String) body(response).get("access_token");
    return new Session(SignedJWT.parse(token).getJWTClaimsSet().getSubject(), token, zaloToken, null);
  }

  @Test
  void theLinkIsRefusedWithTheDocumentedReasons() throws Exception {
    String local = mobile();
    Session zalo = miniAppSignIn(local);
    // Nobody holds the phone yet (the Zalo identity itself got it recorded).
    HttpResponse<String> none = requestLink(zalo, "dev-phone:" + local);
    assertThat(none.statusCode()).isEqualTo(409);
    assertThat(none.body()).contains("noPhoneHolder");

    String other = mobile();
    String holderId = holder(other);
    Session second = miniAppSignIn(other);
    // A Zalo token that is not the caller's own.
    HttpResponse<String> foreign = post("/auth/identity-link", second.token(),
        "{\"zaloAccessToken\":\"dev-zalo:someone-else\",\"phoneToken\":\"dev-phone:" + other + "\"}");
    assertThat(foreign.statusCode()).isEqualTo(403);
    // An invalid phone token.
    HttpResponse<String> bad = requestLink(second, "garbage");
    assertThat(bad.statusCode()).isEqualTo(400);
    assertThat(bad.body()).contains("invalidPhoneToken");
    // A role holder cannot be linked.
    String roleId = "role-" + UUID.randomUUID();
    jdbc.update("INSERT INTO store_role (id, store_id, code, name) VALUES (?, ?, 'owner', 'Owner')", roleId, "store_" + UUID.randomUUID());
    jdbc.update("INSERT INTO user_rbac_role (user_id, rbac_role_id, id) VALUES (?, ?, ?)", second.identityId(), roleId,
        UUID.randomUUID().toString());
    HttpResponse<String> roled = requestLink(second, "dev-phone:" + other);
    assertThat(roled.statusCode()).isEqualTo(409);
    assertThat(roled.body()).contains("holdsRole");
    assertThat(holderId).isNotNull();
  }

  @Test
  void aGenericStepUpCannotMintAnIdentityLinkProof() throws Exception {
    Session zalo = miniAppSignIn(mobile());
    HttpResponse<String> response = post("/auth/step-up", zalo.token(), "{\"action\":\"IDENTITY_LINK\",\"targetRef\":\"someone\"}");
    assertThat(response.statusCode()).isEqualTo(400);
    HttpResponse<String> totp = post("/auth/step-up/totp", zalo.token(),
        "{\"action\":\"IDENTITY_LINK\",\"targetRef\":\"someone\",\"code\":\"123456\"}");
    assertThat(totp.statusCode()).isEqualTo(400);
  }
}
