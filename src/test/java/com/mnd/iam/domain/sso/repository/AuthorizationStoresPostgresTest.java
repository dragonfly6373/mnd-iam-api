package com.mnd.iam.domain.sso.repository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * E03-T01: the three stores of the authorization server on the {@code V008} tables (PostgreSQL
 * 18). Registered clients keep only bcrypt digests (OD4-A, H1); authorizations keep no token
 * value (OD1-A, H2); consents use the library's JDBC service.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class AuthorizationStoresPostgresTest {

  private static final String AUDIT = "audit.sso.client";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired RegisteredClientRepository clients;
  @Autowired OAuth2AuthorizationService authorizations;
  @Autowired OAuth2AuthorizationConsentService consents;
  @Autowired PasswordEncoder encoder;
  @Autowired TokenDigester digester;
  @Autowired JdbcTemplate jdbc;
  @Autowired WebApplicationContext context;

  // ---- registered clients ----------------------------------------------------------------------

  @Test
  void aClientRoundTripsWithEveryFieldAndOnlyADigestAtRest() {
    String raw = "raw-" + UUID.randomUUID();
    Instant issuedAt = Instant.now().truncatedTo(ChronoUnit.MICROS).minus(Duration.ofDays(1));
    Instant secretExpiresAt = issuedAt.plus(Duration.ofDays(90));
    RegisteredClient client = RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId("pos-" + UUID.randomUUID())
        .clientIdIssuedAt(issuedAt)
        .clientSecret(raw)
        .clientSecretExpiresAt(secretExpiresAt)
        .clientName("POS terminal")
        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
        .redirectUri("https://admin.example.com/callback")
        .postLogoutRedirectUri("https://admin.example.com/")
        .scope(OidcScopes.OPENID).scope("store.read")
        .clientSettings(ClientSettings.builder().requireProofKey(true).build())
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5))
            .reuseRefreshTokens(false).build())
        .build();

    clients.save(client);

    RegisteredClient loaded = clients.findByClientId(client.getClientId());
    assertThat(loaded).isNotNull();
    assertThat(loaded.getId()).isEqualTo(client.getId());
    assertThat(loaded.getClientIdIssuedAt()).isEqualTo(issuedAt);
    assertThat(loaded.getClientSecretExpiresAt()).isEqualTo(secretExpiresAt);
    assertThat(loaded.getClientName()).isEqualTo("POS terminal");
    assertThat(loaded.getClientAuthenticationMethods()).isEqualTo(client.getClientAuthenticationMethods());
    assertThat(loaded.getAuthorizationGrantTypes()).isEqualTo(client.getAuthorizationGrantTypes());
    assertThat(loaded.getRedirectUris()).isEqualTo(client.getRedirectUris());
    assertThat(loaded.getPostLogoutRedirectUris()).isEqualTo(client.getPostLogoutRedirectUris());
    assertThat(loaded.getScopes()).isEqualTo(client.getScopes());
    assertThat(loaded.getClientSettings()).isEqualTo(client.getClientSettings());
    assertThat(loaded.getTokenSettings()).isEqualTo(client.getTokenSettings());
    assertThat(clients.findById(client.getId())).isNotNull();

    assertThat(loaded.getClientSecret()).startsWith("{bcrypt}");
    assertThat(encoder.matches(raw, loaded.getClientSecret())).isTrue();
    assertThat(encoder.matches(raw + "x", loaded.getClientSecret())).isFalse();
    assertThat(rowText("oauth2_registered_client", client.getId())).doesNotContain(raw);
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.client.saved clientId=" + client.getClientId());
    logs.assertNotContains(raw, loaded.getClientSecret());
  }

  @Test
  void theDatabaseRefusesASecretThatIsNotABcryptDigest() {
    assertThatThrownBy(() -> jdbc.update("INSERT INTO oauth2_registered_client (id, client_id, client_secret, "
            + "client_name, client_authentication_methods, authorization_grant_types, scopes, client_settings, "
            + "token_settings) VALUES (?, ?, '{noop}plain', 'x', 'client_secret_basic', 'client_credentials', "
            + "'read', '{}', '{}')", UUID.randomUUID().toString(), "noop-" + UUID.randomUUID()))
        .isInstanceOf(DataIntegrityViolationException.class);
  }

  @Test
  void theTokenEndpointAuthenticatesAgainstTheStoredDigest() throws Exception {
    MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    String raw = "svc-secret-" + UUID.randomUUID();
    String clientId = "svc-" + UUID.randomUUID();
    clients.save(RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId(clientId).clientSecret(raw)
        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
        .scope("store.read")
        .build());

    mvc.perform(post("/oauth2/token").param("grant_type", "client_credentials")
            .header("Authorization", basic(clientId, raw + "-wrong")))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.error").value("invalid_client"));

    // The right secret passes client authentication, and the active signing key (E03-T02) signs the
    // token. The stored authorization holds only digests of it (OD1-A).
    String body = mvc.perform(post("/oauth2/token").param("grant_type", "client_credentials")
            .header("Authorization", basic(clientId, raw)))
        .andExpect(status().isOk())
        .andReturn().getResponse().getContentAsString();
    String accessToken = com.jayway.jsonpath.JsonPath.read(body, "$.access_token");
    String row = jdbc.queryForObject("SELECT row_to_json(a)::text FROM oauth2_authorization a WHERE "
        + "registered_client_id = (SELECT id FROM oauth2_registered_client WHERE client_id = ?)", String.class, clientId);
    assertThat(row).doesNotContain(accessToken);
    logs.assertNotContains(raw, accessToken);
  }

  // ---- authorizations --------------------------------------------------------------------------

  @Test
  void anAuthorizationStoresNoTokenValueAndIsFoundByEachOne() {
    RegisteredClient client = publicClient();
    Tokens t = new Tokens();
    OAuth2Authorization authorization = fullAuthorization(client, t);

    authorizations.save(authorization);

    String row = rowText("oauth2_authorization", authorization.getId());
    for (String value : t.values()) {
      assertThat(row).doesNotContain(value);
    }
    assertThat(jdbc.queryForObject("SELECT octet_length(refresh_token_digest) FROM oauth2_authorization WHERE id = ?",
        Integer.class, authorization.getId())).isEqualTo(32);

    assertFoundBy(t.state, new OAuth2TokenType(OAuth2ParameterNames.STATE), authorization);
    assertFoundBy(t.code, new OAuth2TokenType(OAuth2ParameterNames.CODE), authorization);
    assertFoundBy(t.access, OAuth2TokenType.ACCESS_TOKEN, authorization);
    assertFoundBy(t.idToken, new OAuth2TokenType("id_token"), authorization);
    assertFoundBy(t.refresh, OAuth2TokenType.REFRESH_TOKEN, authorization);

    // Each value carries itself only in the lookup that presented it.
    OAuth2Authorization byRefresh = authorizations.findByToken(t.refresh, null);
    assertThat(byRefresh.getRefreshToken().getToken().getTokenValue()).isEqualTo(t.refresh);
    assertThat(byRefresh.getAccessToken().getToken().getTokenValue()).startsWith("{digest}");
    assertThat(byRefresh.getAccessToken().getToken().getScopes()).containsExactlyInAnyOrder("openid", "store.read");
    assertThat(byRefresh.getAccessToken().getClaims()).containsEntry("sub", "auth_identity_1");
    assertThat(byRefresh.getToken(OidcIdToken.class).getToken().getClaims()).containsEntry("sub", "auth_identity_1");
    assertThat(byRefresh.<String>getAttribute(OAuth2ParameterNames.STATE)).startsWith("{digest}");
    OAuth2AuthorizationRequest request = byRefresh.getAttribute(OAuth2AuthorizationRequest.class.getName());
    assertThat(request.getRedirectUri()).isEqualTo("http://127.0.0.1:5173/");

    assertThat(authorizations.findByToken(t.refresh + "x", null)).isNull();
    assertThat(authorizations.findByToken(t.refresh, OAuth2TokenType.ACCESS_TOKEN)).isNull();
    assertThat(authorizations.findByToken(t.refresh, new OAuth2TokenType("device_code"))).isNull();
    logs.assertNotContains(t.values().toArray(String[]::new));
  }

  @Test
  void aReloadedAndResavedAuthorizationKeepsItsLookups() {
    RegisteredClient client = publicClient();
    Tokens t = new Tokens();
    OAuth2Authorization authorization = fullAuthorization(client, t);
    authorizations.save(authorization);

    // As the code provider does on code reuse: load, invalidate a token, save the same object.
    OAuth2Authorization loaded = authorizations.findById(authorization.getId());
    assertThat(loaded).isNotNull();
    OAuth2Authorization invalidated = OAuth2Authorization.from(loaded)
        .token(loaded.getAccessToken().getToken(), metadata -> metadata.put(
            OAuth2Authorization.Token.INVALIDATED_METADATA_NAME, true))
        .build();
    authorizations.save(invalidated);

    for (String value : List.of(t.state, t.code, t.access, t.idToken, t.refresh)) {
      assertThat(authorizations.findByToken(value, null)).as("lookup after re-save").isNotNull();
    }
    assertThat(authorizations.findByToken(t.access, OAuth2TokenType.ACCESS_TOKEN).getAccessToken().isInvalidated())
        .isTrue();
    assertThat(rowText("oauth2_authorization", authorization.getId())).doesNotContain(t.access);
  }

  @Test
  void rotatingTheRefreshTokenReplacesItsDigest() {
    RegisteredClient client = publicClient();
    Tokens t = new Tokens();
    authorizations.save(fullAuthorization(client, t));

    OAuth2Authorization found = authorizations.findByToken(t.refresh, OAuth2TokenType.REFRESH_TOKEN);
    String rotated = "refresh-" + UUID.randomUUID();
    authorizations.save(OAuth2Authorization.from(found)
        .refreshToken(new OAuth2RefreshToken(rotated, Instant.now(), Instant.now().plusSeconds(3600)))
        .build());

    assertThat(authorizations.findByToken(rotated, OAuth2TokenType.REFRESH_TOKEN)).isNotNull();
    // The replaced token no longer matches (and, being a reuse, revokes the family: see the next tests).
    assertThat(authorizations.findByToken(t.refresh, OAuth2TokenType.REFRESH_TOKEN)).isNull();
  }

  @Test
  void removedAuthorizationsAreNotFound() {
    RegisteredClient client = publicClient();
    Tokens t = new Tokens();
    OAuth2Authorization authorization = fullAuthorization(client, t);
    authorizations.save(authorization);

    authorizations.remove(authorization);

    assertThat(authorizations.findById(authorization.getId())).isNull();
    assertThat(authorizations.findByToken(t.refresh, null)).isNull();
    logs.assertLogged(Severity.INFO, DigestingAuthorizationService.class.getName(),
        "sso.authorization.removed id=" + authorization.getId());
  }

  @Test
  void theDigestDependsOnTheServerKey() {
    TokenDigester other = new TokenDigester(Base64.getEncoder().encodeToString(new byte[32]));
    assertThat(TokenDigester.same(digester.digest("same-value"), other.digest("same-value"))).isFalse();
  }

  @Test
  void deviceFlowAuthorizationsAreRefused() {
    RegisteredClient client = publicClient();
    OAuth2Authorization device = OAuth2Authorization.withRegisteredClient(client)
        .principalName("auth_identity_1")
        .authorizationGrantType(AuthorizationGrantType.DEVICE_CODE)
        .token(new OAuth2DeviceCode("device-" + UUID.randomUUID(), Instant.now(), Instant.now().plusSeconds(300)))
        .build();
    assertThatThrownBy(() -> authorizations.save(device)).isInstanceOf(IllegalArgumentException.class);
    logs.assertLogged(Severity.WARNING, DigestingAuthorizationService.class.getName(),
        "sso.authorization.save.rejected id=" + device.getId() + " reason=deviceFlowDisabled");
  }

  // ---- consents --------------------------------------------------------------------------------

  @Test
  void consentsAreSavedFoundAndRemoved() {
    RegisteredClient client = publicClient();
    OAuth2AuthorizationConsent consent = OAuth2AuthorizationConsent.withId(client.getId(), "auth_identity_7")
        .scope(OidcScopes.OPENID).scope("store.read")
        .build();

    consents.save(consent);
    OAuth2AuthorizationConsent found = consents.findById(client.getId(), "auth_identity_7");
    assertThat(found).isNotNull();
    assertThat(found.getScopes()).containsExactlyInAnyOrder("openid", "store.read");

    consents.remove(found);
    assertThat(consents.findById(client.getId(), "auth_identity_7")).isNull();
  }

  // ---- helpers ---------------------------------------------------------------------------------

  private void assertFoundBy(String value, OAuth2TokenType type, OAuth2Authorization expected) {
    for (OAuth2TokenType hint : new OAuth2TokenType[] {type, null}) {
      OAuth2Authorization found = authorizations.findByToken(value, hint);
      assertThat(found).as("found by %s with hint %s", type.getValue(), hint).isNotNull();
      assertThat(found.getId()).isEqualTo(expected.getId());
      assertThat(found.getPrincipalName()).isEqualTo("auth_identity_1");
      assertThat(found.getAuthorizedScopes()).containsExactlyInAnyOrder("openid", "store.read");
      boolean carriesValue = value.equals(found.getAttribute(OAuth2ParameterNames.STATE))
          || (found.getToken(value) != null);
      assertThat(carriesValue).as("the presented %s is carried by the result", type.getValue()).isTrue();
    }
  }

  @Test
  void aRotatedOutRefreshTokenIsRememberedAndItsReuseRevokesTheAuthorization() {
    RegisteredClient client = publicClient();
    String first = "refresh-1-" + UUID.randomUUID();
    String second = "refresh-2-" + UUID.randomUUID();
    OAuth2Authorization original = OAuth2Authorization.withRegisteredClient(client)
        .id(UUID.randomUUID().toString()).principalName("user")
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .authorizedScopes(Set.of("openid"))
        .refreshToken(new OAuth2RefreshToken(first, Instant.now(), Instant.now().plusSeconds(600)))
        .build();
    authorizations.save(original);
    OAuth2Authorization rotated = OAuth2Authorization.from(original)
        .token(new OAuth2RefreshToken(second, Instant.now(), Instant.now().plusSeconds(600))).build();
    authorizations.save(rotated);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM oauth2_refresh_token_rotated WHERE authorization_id = ?",
        Integer.class, original.getId())).isEqualTo(1);
    // Saving the same token again records nothing new.
    authorizations.save(rotated);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM oauth2_refresh_token_rotated WHERE authorization_id = ?",
        Integer.class, original.getId())).isEqualTo(1);
    assertThat(authorizations.findByToken(second, OAuth2TokenType.REFRESH_TOKEN)).isNotNull();

    assertThat(authorizations.findByToken(first, OAuth2TokenType.REFRESH_TOKEN)).isNull();
    assertThat(authorizations.findById(original.getId())).as("the family is revoked").isNull();
    assertThat(authorizations.findByToken(second, OAuth2TokenType.REFRESH_TOKEN)).isNull();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM oauth2_refresh_token_rotated WHERE authorization_id = ?",
        Integer.class, original.getId())).isZero();
    logs.assertLogged(Severity.WARNING, DigestingAuthorizationService.class.getName(),
        "sso.refresh_token.reuse_detected authorization=" + original.getId());
    logs.assertLogged(Severity.NOTICE, "audit.sso.token", "sso.refresh_token.family_revoked authorization="
        + original.getId() + " reason=reuse");
    logs.assertNotContains(first, second);
  }

  @Test
  void anUnknownRefreshTokenIsNotAReuse() {
    assertThat(authorizations.findByToken("never-issued-" + UUID.randomUUID(), OAuth2TokenType.REFRESH_TOKEN)).isNull();
    logs.assertNothingAtOrAbove(Severity.WARNING, "sso.refresh_token");
  }

  private RegisteredClient publicClient() {
    RegisteredClient client = RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId("spa-" + UUID.randomUUID())
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
        .redirectUri("http://127.0.0.1:5173/")
        .scope(OidcScopes.OPENID).scope("store.read")
        .clientSettings(ClientSettings.builder().requireProofKey(true).build())
        .tokenSettings(org.springframework.security.oauth2.server.authorization.settings.TokenSettings.builder()
            .reuseRefreshTokens(false).build())
        .build();
    clients.save(client);
    return client;
  }

  private static OAuth2Authorization fullAuthorization(RegisteredClient client, Tokens t) {
    Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
    OAuth2AuthorizationRequest request = OAuth2AuthorizationRequest.authorizationCode()
        .authorizationUri("http://localhost:8081/oauth2/authorize")
        .clientId(client.getClientId())
        .redirectUri("http://127.0.0.1:5173/")
        .scopes(Set.of("openid", "store.read"))
        .state("client-state-1")
        .build();
    // A mutable map, as the providers' claim sets are; the library's type allowlist refuses Map.of.
    Map<String, Object> claims = new HashMap<>(Map.of("sub", "auth_identity_1", "iss", "http://localhost:8081"));
    return OAuth2Authorization.withRegisteredClient(client)
        .principalName("auth_identity_1")
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .authorizedScopes(Set.of("openid", "store.read"))
        .attribute(OAuth2ParameterNames.STATE, t.state)
        .attribute(OAuth2AuthorizationRequest.class.getName(), request)
        .token(new OAuth2AuthorizationCode(t.code, now, now.plusSeconds(300)))
        .token(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, t.access, now, now.plusSeconds(300),
                Set.of("openid", "store.read")),
            metadata -> metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, claims))
        .token(new OidcIdToken(t.idToken, now, now.plusSeconds(300), claims),
            metadata -> metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, claims))
        .refreshToken(new OAuth2RefreshToken(t.refresh, now, now.plusSeconds(3600)))
        .build();
  }

  /** Every column of the row as text (bytea as hex), to prove that no value is stored. */
  private String rowText(String table, String id) {
    return jdbc.queryForObject("SELECT t::text FROM " + table + " t WHERE id = ?", String.class, id);
  }

  private static String basic(String clientId, String secret) {
    return "Basic " + Base64.getEncoder().encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8));
  }

  private static final class Tokens {
    final String state = "state-" + UUID.randomUUID();
    final String code = "code-" + UUID.randomUUID();
    final String access = "eyJhbGciOiJSUzI1NiJ9.access-" + UUID.randomUUID() + ".sig";
    final String idToken = "eyJhbGciOiJSUzI1NiJ9.id-" + UUID.randomUUID() + ".sig";
    final String refresh = "refresh-" + UUID.randomUUID();

    List<String> values() {
      return List.of(state, code, access, idToken, refresh);
    }
  }
}
