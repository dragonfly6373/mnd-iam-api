package com.mnd.iam.domain.apikey;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.domain.apikey.dto.ApiKeyType;
import com.mnd.iam.domain.apikey.dto.CreatedApiKey;
import com.mnd.iam.domain.apikey.service.ApiKeyContract;
import com.mnd.iam.domain.sso.dto.MachineClientCredentials;
import com.mnd.iam.domain.sso.service.MachineClientContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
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

/** E05-T02 (plan P5-A): introspection for downstream services, with a real machine-client token. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "spring.datasource.hikari.maximum-pool-size=6")
@Import(PostgresTestConfiguration.class)
class ApiKeyIntrospectionPostgresTest {

  @RegisterExtension final LogCapture logs = new LogCapture();

  @LocalServerPort int port;
  @Autowired ApiKeyContract keys;
  @Autowired MachineClientContract machines;
  @Autowired JdbcTemplate jdbc;
  @Autowired JsonMapper json;

  private String machine(String scope) throws Exception {
    MachineClientCredentials client = machines.registerServiceClient("test", "intro-" + UUID.randomUUID(),
        Set.of(MachineClientContract.SCOPE_API_KEY_INTROSPECT, MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE));
    String basic = Base64.getEncoder().encodeToString((client.clientId() + ":" + client.clientSecret()).getBytes());
    HttpResponse<String> response = BrowserSession.postForm("http://localhost:" + port + "/oauth2/token",
        "grant_type=client_credentials&scope=" + scope, "Authorization", "Basic " + basic);
    Map<String, Object> body = json.readValue(response.body(), new TypeReference<>() {});
    return (String) body.get("access_token");
  }

  private HttpResponse<String> call(String method, String path, String token, String body) throws Exception {
    HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
        .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body))
        .header("Content-Type", "application/json").header("Authorization", "Bearer " + token);
    return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  private String creator() {
    String id = "ident_" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_identity (id) VALUES (?)", id);
    return id;
  }

  private static String body(String credential, String source) {
    return "{\"credential\":\"" + credential + "\",\"source\":\"" + source + "\"}";
  }

  @Test
  void aValidPublishableKeyIsActiveWithTheTtlAndARevokedOneIsNot() throws Exception {
    String owner = creator();
    CreatedApiKey key = keys.create(owner, "Storefront", ApiKeyType.PUBLISHABLE);
    String token = machine(MachineClientContract.SCOPE_API_KEY_INTROSPECT);

    HttpResponse<String> active = call("POST", "/system/api-keys/introspection", token, body(key.credential(), "API_KEY_HEADER"));
    assertThat(active.statusCode()).isEqualTo(200);
    assertThat(active.body()).contains("\"active\":true", "\"keyId\":\"" + key.id() + "\"", "\"creatorId\":\"" + owner + "\"",
        "\"cacheTtlSeconds\":60");
    assertThat(call("GET", "/system/api-keys/" + key.id() + "/active-publishable", token, null).body()).contains("\"active\":true");

    keys.revoke(owner, key.id());
    HttpResponse<String> revoked = call("POST", "/system/api-keys/introspection", token, body(key.credential(), "BEARER"));
    assertThat(revoked.statusCode()).isEqualTo(200);
    assertThat(revoked.body()).contains("\"active\":false").doesNotContain(key.id());
    assertThat(call("GET", "/system/api-keys/" + key.id() + "/active-publishable", token, null).body()).contains("\"active\":false");
    logs.assertNotContains(key.credential());
  }

  @Test
  void aSecretKeyInTheXApiKeyHeaderIsRefusedButWorksAsABearer() throws Exception {
    CreatedApiKey secret = keys.create(creator(), "Server", ApiKeyType.SECRET);
    String token = machine(MachineClientContract.SCOPE_API_KEY_INTROSPECT);

    HttpResponse<String> header = call("POST", "/system/api-keys/introspection", token, body(secret.credential(), "API_KEY_HEADER"));
    assertThat(header.body()).contains("\"active\":false", "\"reason\":\"invalidApiKeyHeader\"");
    HttpResponse<String> bearer = call("POST", "/system/api-keys/introspection", token, body(secret.credential(), "BEARER"));
    assertThat(bearer.body()).contains("\"active\":true", "\"type\":\"SECRET\"");
    assertThat(call("GET", "/system/api-keys/" + secret.id() + "/active-publishable", token, null).body()).contains("\"active\":false");
    logs.assertNotContains(secret.credential());
  }

  @Test
  void garbageIsInactiveWithoutDetailAndTheRouteNeedsItsScope() throws Exception {
    String token = machine(MachineClientContract.SCOPE_API_KEY_INTROSPECT);
    HttpResponse<String> garbage = call("POST", "/system/api-keys/introspection", token, body("sk_nope", "BEARER"));
    assertThat(garbage.statusCode()).isEqualTo(200);
    assertThat(garbage.body()).contains("\"active\":false").doesNotContain("reason\":\"");

    String wrongScope = machine(MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE);
    assertThat(call("POST", "/system/api-keys/introspection", wrongScope, body("sk_nope", "BEARER")).statusCode()).isEqualTo(403);
  }
}
