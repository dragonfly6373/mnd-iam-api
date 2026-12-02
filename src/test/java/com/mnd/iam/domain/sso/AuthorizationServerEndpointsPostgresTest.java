package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.util.Map;
import java.util.UUID;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * E03-T01: chain 1 (authorization server) and the last chain, through the real filter chains.
 * Discovery lists exactly the OD2-A endpoint set; disabled endpoints never reach the module;
 * health stays public (OD3-A).
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class AuthorizationServerEndpointsPostgresTest {

  private static final String ISSUER = "http://localhost:8081";

  /** Every endpoint key the metadata may carry (OD2-A); jwks_uri is the key-set location. */
  private static final Set<String> OAUTH2_ENDPOINTS = Set.of(
      "authorization_endpoint", "token_endpoint", "jwks_uri", "revocation_endpoint");
  private static final Set<String> OIDC_ENDPOINTS = Set.of(
      "authorization_endpoint", "token_endpoint", "jwks_uri", "revocation_endpoint", "userinfo_endpoint",
      "end_session_endpoint");

  @Autowired WebApplicationContext context;
  @Autowired JsonMapper json;
  @Autowired RegisteredClientRepository clients;
  MockMvc mvc;

  @BeforeEach
  void setUp() {
    mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
  }

  @Test
  void oidcDiscoveryListsExactlyTheEnabledEndpoints() throws Exception {
    Map<String, Object> metadata = metadata("/.well-known/openid-configuration");
    assertThat(metadata.get("issuer")).isEqualTo(ISSUER);
    assertThat(endpointKeys(metadata)).isEqualTo(new TreeSet<>(OIDC_ENDPOINTS));
    assertThat(metadata).doesNotContainKeys("introspection_endpoint_auth_methods_supported",
        "device_authorization_endpoint", "pushed_authorization_request_endpoint", "registration_endpoint");
    assertThat(metadata.get("userinfo_endpoint")).isEqualTo(ISSUER + "/userinfo");
    assertThat(metadata.get("jwks_uri")).isEqualTo(ISSUER + "/oauth2/jwks");
  }

  @Test
  void oauth2MetadataListsExactlyTheEnabledEndpoints() throws Exception {
    Map<String, Object> metadata = metadata("/.well-known/oauth-authorization-server");
    assertThat(metadata.get("issuer")).isEqualTo(ISSUER);
    assertThat(endpointKeys(metadata)).isEqualTo(new TreeSet<>(OAUTH2_ENDPOINTS));
    assertThat(metadata).doesNotContainKeys("introspection_endpoint_auth_methods_supported",
        "device_authorization_endpoint", "pushed_authorization_request_endpoint", "registration_endpoint");
  }

  @Test
  void theIssuerDoesNotFollowTheHostHeader() throws Exception {
    MvcResult result = mvc.perform(get("/.well-known/openid-configuration").header("Host", "evil.example:443"))
        .andExpect(status().isOk()).andReturn();
    Map<String, Object> metadata = json.readValue(result.getResponse().getContentAsString(), new TypeReference<>() {});
    assertThat(metadata.get("issuer")).isEqualTo(ISSUER);
    assertThat(metadata.get("token_endpoint")).isEqualTo(ISSUER + "/oauth2/token");
  }

  @Test
  void jwksIsPublicAndPublishesOnlyPublicSigningKeys() throws Exception {
    // Key contents and rotation: SigningKeyEndpointsPostgresTest (E03-T02).
    mvc.perform(get("/oauth2/jwks"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.keys").isNotEmpty())
        .andExpect(jsonPath("$.keys[*].alg").value(org.hamcrest.Matchers.everyItem(org.hamcrest.Matchers.is("RS256"))))
        .andExpect(jsonPath("$.keys[*].d").isEmpty());
  }

  @Test
  void theTokenEndpointIsServedByTheAuthorizationServer() throws Exception {
    // No client is registered under this id: the module answers with its own OAuth2 error.
    mvc.perform(post("/oauth2/token").param("grant_type", "client_credentials")
            .with(request -> {
              request.addHeader("Authorization", "Basic dW5rbm93bjp3cm9uZw==");
              return request;
            }))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.error").value("invalid_client"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"/oauth2/introspect", "/oauth2/device_authorization", "/oauth2/device_verification",
      "/oauth2/par", "/oauth2/register", "/connect/register"})
  void disabledEndpointsNeverReachTheAuthorizationServer(String path) throws Exception {
    // The last chain's envelope, not an OAuth2 error body: chain 1 did not handle the request.
    mvc.perform(post(path).contentType(MediaType.APPLICATION_FORM_URLENCODED).param("token", "x"))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.errors[0].code").value("VALIDATION_ERROR"))
        .andExpect(jsonPath("$.error").doesNotExist());
  }

  @Test
  void healthStaysPublicWithoutASession() throws Exception {
    mvc.perform(get("/health")).andExpect(status().isOk()).andExpect(content().string("ok"))
        .andExpect(header().doesNotExist("Set-Cookie"));
    mvc.perform(get("/health/liveness")).andExpect(status().isOk());
    mvc.perform(get("/health/readiness")).andExpect(status().isOk()).andExpect(content().string("ready"));
  }

  @Test
  void otherPathsAreDeniedWithTheEnvelopeAndNoSession() throws Exception {
    MvcResult result = mvc.perform(get("/iam/me"))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.errors[0].code").value("VALIDATION_ERROR"))
        .andExpect(header().doesNotExist("Set-Cookie"))
        .andReturn();
    assertThat(result.getRequest().getSession(false)).isNull();
  }

  @Test
  void anAuthorizationRequestForAnUnknownClientIsRefusedWithoutRedirect() throws Exception {
    // RFC 6749 §4.1.2.1: an invalid client_id is reported to the user, never redirected.
    // The module reads GET parameters from the query string, so they go into the URI.
    mvc.perform(get("/oauth2/authorize?response_type=code&client_id=nobody&scope=openid"
            + "&redirect_uri=http://localhost:5173/").accept(MediaType.TEXT_HTML))
        .andExpect(status().isBadRequest())
        .andExpect(status().reason(org.hamcrest.Matchers.containsString("client_id")))
        .andExpect(header().doesNotExist("Location"));
  }

  @Test
  void anUnauthenticatedAuthorizationRequestIsSentToTheSignInPage() throws Exception {
    String clientId = "spa-" + UUID.randomUUID();
    clients.save(RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId(clientId)
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .redirectUri("http://localhost:5173/")
        .scope("openid")
        .clientSettings(ClientSettings.builder().requireProofKey(true).build())
        .build());
    // E03-T03: a browser goes to the sign-in page of chain 2; SignInPostgresTest follows the whole flow.
    MvcResult result = mvc.perform(get("/oauth2/authorize?response_type=code&client_id=" + clientId + "&scope=openid"
            + "&redirect_uri=http://localhost:5173/&state=s1"
            + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
            .accept(MediaType.TEXT_HTML))
        .andExpect(status().isFound())
        .andReturn();
    assertThat(result.getResponse().getRedirectedUrl()).endsWith("/login");
    // Non-browser callers (no text/html) still get 401, not a redirect.
    mvc.perform(get("/oauth2/authorize?response_type=code&client_id=" + clientId + "&scope=openid"
            + "&redirect_uri=http://localhost:5173/&state=s1"
            + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
            .accept(MediaType.APPLICATION_JSON))
        .andExpect(status().isUnauthorized());
  }

  private Map<String, Object> metadata(String path) throws Exception {
    MvcResult result = mvc.perform(get(path)).andExpect(status().isOk()).andReturn();
    return json.readValue(result.getResponse().getContentAsString(), new TypeReference<>() {});
  }

  private static Set<String> endpointKeys(Map<String, Object> metadata) {
    return metadata.keySet().stream()
        .filter(key -> key.endsWith("_endpoint") || key.equals("jwks_uri"))
        .collect(Collectors.toCollection(TreeSet::new));
  }
}
