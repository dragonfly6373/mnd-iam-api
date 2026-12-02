package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.sso.service.SigningKeyService;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.MutableClock;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * E03-T02 through the real filter chains: JWKS content, the {@code kid} of issued tokens, rotation
 * with overlap seen from tokens, the fail-closed {@code 503} path (OD4-A, F32, F36), and the
 * chain-1 decoder following the published key set (H2).
 *
 * <p>Key state is global in the shared database, so each test empties {@code signing_key} and
 * leaves a freshly bootstrapped key behind.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import({PostgresTestConfiguration.class, SigningKeyEndpointsPostgresTest.Clocks.class})
class SigningKeyEndpointsPostgresTest {

  private static final Instant T0 = Instant.parse("2026-11-21T08:00:00Z");
  private static final String SECRET = "s3cret-" + UUID.randomUUID();

  @TestConfiguration(proxyBeanMethods = false)
  static class Clocks {
    @Bean
    MutableClock testClock() {
      return new MutableClock(T0);
    }
  }

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired WebApplicationContext context;
  @Autowired JsonMapper json;
  @Autowired RegisteredClientRepository clients;
  @Autowired SigningKeyService keys;
  @Autowired MutableClock clock;
  @Autowired JdbcTemplate jdbc;
  @Autowired JwtDecoder decoder;
  MockMvc mvc;
  String clientId;

  @BeforeEach
  void setUp() {
    mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    clock.set(T0);
    jdbc.update("DELETE FROM signing_key");
    keys.initialize();
    clientId = "m2m-" + UUID.randomUUID();
    clients.save(RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId(clientId)
        .clientSecret("{bcrypt}" + new BCryptPasswordEncoder().encode(SECRET))
        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
        .scope("probe")
        .build());
  }

  @AfterEach
  void leaveAKeyForOtherTests() {
    jdbc.update("DELETE FROM signing_key");
    keys.initialize();
  }

  @Test
  void jwksListsThePublicKeysOnlyAndATokenCarriesTheActiveKidAndVerifiesAgainstIt() throws Exception {
    keys.rotateNow("operator-1", "drill", false);
    keys.reload();
    JWKSet jwks = jwks();
    assertThat(jwks.getKeys()).hasSize(2);
    for (JWK key : jwks.getKeys()) {
      assertThat(key.getKeyUse().identifier()).isEqualTo("sig");
      assertThat(key.getAlgorithm().getName()).isEqualTo("RS256");
      assertThat(key.isPrivate()).isFalse();
      assertThat(key.toJSONObject()).doesNotContainKeys("d", "p", "q", "dp", "dq", "qi");
    }
    String token = issueToken();
    SignedJWT jwt = SignedJWT.parse(token);
    assertThat(jwt.getHeader().getKeyID()).isEqualTo(keys.activeKey().getKeyID());
    assertThat(jwt.verify(new RSASSAVerifier(((RSAKey) jwks.getKeyByKeyId(jwt.getHeader().getKeyID())).toRSAPublicKey())))
        .isTrue();
  }

  @Test
  void rotationKeepsOldTokensVerifiableUntilTheRetentionEnds() throws Exception {
    String tokenA = issueToken();
    String kidA = SignedJWT.parse(tokenA).getHeader().getKeyID();

    keys.rotateNow("operator-1", "drill", false);
    clock.advance(Duration.ofHours(24));
    keys.runMaintenance();
    keys.reload();
    String tokenB = issueToken();
    String kidB = SignedJWT.parse(tokenB).getHeader().getKeyID();
    assertThat(kidB).isNotEqualTo(kidA);
    assertThat(kids(jwks())).containsExactlyInAnyOrder(kidA, kidB);
    assertThat(verifies(tokenA)).isTrue();
    assertThat(verifies(tokenB)).isTrue();

    // The decoder of chain 1 reads the same published set (H2): a key changed in the database alone
    // is seen after one reload, without a restart.
    assertThat(decoder.decode(tokenB).getTokenValue()).isEqualTo(tokenB);

    clock.advance(Duration.ofHours(25));
    keys.runMaintenance();
    keys.reload();
    assertThat(kids(jwks())).containsExactly(kidB);
    assertThat(verifies(tokenA)).isFalse();
    assertThat(verifies(tokenB)).isTrue();
    assertThat(jdbc.queryForObject("SELECT private_key_ciphertext IS NULL FROM signing_key WHERE kid = ?",
        Boolean.class, kidA)).isTrue();
    assertThat(jdbc.queryForObject("SELECT state FROM signing_key WHERE kid = ?", String.class, kidA))
        .isEqualTo("expired");
  }

  @Test
  void aNewlyPublishedKeyIsSeenByTheDecoderAfterOneReload() throws Exception {
    // Another instance promoted a key: this instance sees it only through the database.
    SigningKeyService other = new SigningKeyService(
        context.getBean(com.mnd.iam.domain.sso.repository.SigningKeyRepository.class),
        context.getBean(com.mnd.iam.domain.sso.service.SigningKeyEncryptor.class),
        context.getBean(com.mnd.iam.domain.sso.service.SigningKeySettings.class),
        new org.springframework.transaction.support.TransactionTemplate(
            context.getBean(org.springframework.transaction.PlatformTransactionManager.class)),
        clock, "");
    other.rotateNow("operator-2", "other instance", true);
    keys.reload();
    String token = issueToken();
    assertThat(SignedJWT.parse(token).getHeader().getKeyID()).isEqualTo(keys.activeKey().getKeyID());
    assertThat(decoder.decode(token)).isNotNull();
  }

  @Test
  void withoutAUsableActiveKeyTheTokenEndpointAnswers503AndJwksStillServesTheStoredKeys() throws Exception {
    String kid = keys.activeKey().getKeyID();
    jdbc.update("UPDATE signing_key SET private_key_ciphertext = '\\x0102030405060708090a0b0c0d0e0f10' WHERE kid = ?",
        kid);
    keys.reload();

    mvc.perform(post("/oauth2/token").param("grant_type", "client_credentials").param("scope", "probe")
            .header("Authorization", basic()))
        .andExpect(status().isServiceUnavailable())
        .andExpect(jsonPath("$.error").value("temporarily_unavailable"));
    logs.assertLogged(Severity.ALERT, SigningKeyService.class.getName(), "sso.signing_key.unavailable reason=undecryptable");
    assertThat(kids(jwks())).containsExactly(kid);
    logs.assertNotContains(SECRET);
  }

  @Test
  void withNoActiveKeyAtAllTheTokenEndpointAnswers503() throws Exception {
    jdbc.update("DELETE FROM signing_key");
    keys.reload();
    assertUnavailable("missing");
    assertThat(jwks().getKeys()).isEmpty();
  }

  @Test
  void aKeyStoredUnderAnotherKeyEncryptionKeyAnswers503AndStaysPublished() throws Exception {
    String kid = keys.activeKey().getKeyID();
    jdbc.update("UPDATE signing_key SET kek_fingerprint = '\\x0000000000000000' WHERE kid = ?", kid);
    keys.reload();
    assertUnavailable("keyEncryptionKeyMismatch");
    assertThat(kids(jwks())).containsExactly(kid);
  }

  private void assertUnavailable(String reason) throws Exception {
    mvc.perform(post("/oauth2/token").param("grant_type", "client_credentials").param("scope", "probe")
            .header("Authorization", basic()))
        .andExpect(status().isServiceUnavailable())
        .andExpect(jsonPath("$.error").value("temporarily_unavailable"));
    logs.assertLogged(Severity.ALERT, SigningKeyService.class.getName(), "sso.signing_key.unavailable reason=" + reason);
  }

  // ---- helpers ---------------------------------------------------------------------------------

  private String basic() {
    return "Basic " + java.util.Base64.getEncoder().encodeToString((clientId + ":" + SECRET).getBytes());
  }

  private String issueToken() throws Exception {
    MvcResult result = mvc.perform(post("/oauth2/token").param("grant_type", "client_credentials")
            .param("scope", "probe").header("Authorization", basic()))
        .andExpect(status().isOk()).andReturn();
    Map<String, Object> body = json.readValue(result.getResponse().getContentAsString(), new TypeReference<>() {});
    return (String) body.get("access_token");
  }

  private JWKSet jwks() throws Exception {
    MvcResult result = mvc.perform(get("/oauth2/jwks")).andExpect(status().isOk()).andReturn();
    return JWKSet.parse(result.getResponse().getContentAsString());
  }

  private static List<String> kids(JWKSet set) {
    return set.getKeys().stream().map(JWK::getKeyID).collect(Collectors.toList());
  }

  /** Whether the token's signature verifies against the key with its kid in the current JWKS. */
  private boolean verifies(String token) throws Exception {
    SignedJWT jwt = SignedJWT.parse(token);
    JWK key = jwks().getKeyByKeyId(jwt.getHeader().getKeyID());
    return key != null && jwt.verify(new RSASSAVerifier(((RSAKey) key).toRSAPublicKey()));
  }
}
