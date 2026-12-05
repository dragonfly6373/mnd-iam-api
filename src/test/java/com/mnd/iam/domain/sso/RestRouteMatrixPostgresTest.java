package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.domain.sso.dto.MachineClientCredentials;
import com.mnd.iam.domain.sso.service.MachineClientContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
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
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * E03-T08: the route matrix document {@code 02-4_SAD_REST_Route_Matrix.md}, the controllers' mappings under the
 * chain-3 prefixes, and the chain's rules agree. Every listed route is {@code 401} without a credential and
 * {@code 403} for the wrong kind of caller, and the right kind passes the chain.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class RestRouteMatrixPostgresTest {

  private static final Pattern ROW = Pattern.compile("^\\| `(GET|POST|PUT|PATCH|DELETE)` \\| `([^`]+)` \\| (person|machine|secret-key) \\|");
  private static final List<String> PREFIXES = List.of("/iam/", "/keys/", "/invites/", "/system/", "/auth/");

  @LocalServerPort int port;
  @Autowired RequestMappingHandlerMapping mappings;
  @Autowired JwtEncoder encoder;
  @Autowired JdbcTemplate jdbc;
  @Autowired JsonMapper json;
  @Autowired MachineClientContract machines;
  @Autowired com.mnd.iam.domain.apikey.service.ApiKeyContract apiKeys;

  private record Route(String method, String path, String caller) {}

  private static List<Route> documented() throws Exception {
    return Files.readAllLines(Path.of(".rules/docs/02-4_SAD_REST_Route_Matrix.md")).stream().map(ROW::matcher)
        .filter(Matcher::find).map(m -> new Route(m.group(1), m.group(2), m.group(3))).toList();
  }

  @Test
  void theDocumentedMatrixEqualsTheControllerMappings() throws Exception {
    Set<String> fromDoc = new TreeSet<>();
    documented().forEach(route -> fromDoc.add(route.method() + " " + route.path()));
    Set<String> fromCode = new TreeSet<>();
    for (Map.Entry<RequestMappingInfo, HandlerMethod> entry : mappings.getHandlerMethods().entrySet()) {
      Set<String> patterns = entry.getKey().getPathPatternsCondition().getPatternValues();
      for (String pattern : patterns) {
        if (PREFIXES.stream().anyMatch(prefix -> pattern.startsWith(prefix) || pattern.equals(prefix.substring(0, prefix.length() - 1)))) {
          entry.getKey().getMethodsCondition().getMethods()
              .forEach(method -> fromCode.add(method.name() + " " + pattern));
        }
      }
    }
    assertThat(fromDoc).isNotEmpty();
    assertThat(fromCode).isEqualTo(fromDoc);
  }

  @Test
  void everyRouteIs401WithoutACredentialAnd403ForTheWrongKindAndPassesTheChainForTheRightOne() throws Exception {
    String person = person();
    MachineClientCredentials client = machines.registerServiceClient("test", "matrix-" + UUID.randomUUID(),
        Set.of(MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE, MachineClientContract.SCOPE_STEP_UP_CONSUME,
            MachineClientContract.SCOPE_PHONE_VERIFICATION_READ, MachineClientContract.SCOPE_API_KEY_INTROSPECT,
            MachineClientContract.SCOPE_ZALO_LOCATION_RESOLVE));
    String machine = machine(client);
    String creator = "ident_" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_identity (id) VALUES (?)", creator);
    String secretKey = apiKeys.create(creator, "matrix", com.mnd.iam.domain.apikey.dto.ApiKeyType.SECRET).credential();
    String publishableKey = apiKeys.create(creator, "matrix", com.mnd.iam.domain.apikey.dto.ApiKeyType.PUBLISHABLE).credential();
    for (Route route : documented()) {
      String path = route.path().replaceAll("\\{[^}]+}", "x");
      String label = route.method() + " " + route.path();
      assertThat(status(route.method(), path, null)).as(label + " without credential").isEqualTo(401);
      Map<String, String> credentials = Map.of("person", person, "machine", machine, "secret-key", secretKey,
          "publishable-key", publishableKey);
      String right = credentials.get(route.caller());
      for (Map.Entry<String, String> other : credentials.entrySet()) {
        if (!other.getKey().equals(route.caller())) {
          assertThat(status(route.method(), path, other.getValue())).as(label + " wrong kind " + other.getKey()).isEqualTo(403);
        }
      }
      // The right kind passes the chain: the answer is the service's (200 ... 409, or its own 401 for a bad code).
      HttpResponse<String> passed = call(route.method(), path, right);
      boolean chainChallenge = passed.statusCode() == 401 && passed.headers().firstValue("WWW-Authenticate").isPresent();
      assertThat(chainChallenge).as(label + " right kind passes the chain (a service-level 401 has no challenge header)").isFalse();
      // Every caller kind, persons included: a chain refusal has the message "Forbidden", a service refusal (missing
      // permission, step-up) its own. A mapped route with no chain rule (denyAll, run 30 blocker) fails here.
      assertThat(passed.statusCode() == 403 && passed.body().contains("\"message\":\"Forbidden\"")).as(label
          + " right kind and scope is not refused by the chain: " + passed.body()).isFalse();
    }
  }

  private int status(String method, String path, String token) throws Exception {
    return call(method, path, token).statusCode();
  }

  private HttpResponse<String> call(String method, String path, String token) throws Exception {
    HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
        .method(method, HttpRequest.BodyPublishers.ofString("{}")).header("Content-Type", "application/json");
    if (token != null) {
      request.header("Authorization", "Bearer " + token);
    }
    return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  private String person() {
    String id = "ident_" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_identity (id) VALUES (?)", id);
    Instant now = Instant.now().minusSeconds(5);
    return encoder.encode(JwtEncoderParameters.from(JwsHeader.with(SignatureAlgorithm.RS256).build(),
        JwtClaimsSet.builder().issuer("http://localhost:8081").subject(id).issuedAt(now).expiresAt(now.plusSeconds(300))
            .claim("claims_version", 1L).build())).getTokenValue();
  }

  private String machine(MachineClientCredentials client) throws Exception {
    String basic = Base64.getEncoder().encodeToString((client.clientId() + ":" + client.clientSecret()).getBytes());
    HttpResponse<String> response = BrowserSession.postForm("http://localhost:" + port + "/oauth2/token",
        "grant_type=client_credentials&scope=" + String.join("+", MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE,
            MachineClientContract.SCOPE_STEP_UP_CONSUME, MachineClientContract.SCOPE_PHONE_VERIFICATION_READ, MachineClientContract.SCOPE_ZALO_LOCATION_RESOLVE,
            MachineClientContract.SCOPE_API_KEY_INTROSPECT), "Authorization",
        "Basic " + basic);
    Map<String, Object> body = json.readValue(response.body(), new TypeReference<>() {});
    return (String) body.get("access_token");
  }
}
