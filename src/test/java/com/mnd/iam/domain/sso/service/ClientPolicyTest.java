package com.mnd.iam.domain.sso.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

/** E03-T04: what a registered client must look like. */
class ClientPolicyTest {

  private final ClientPolicy prod = new ClientPolicy(Duration.ofMinutes(23 * 60), true);
  private final ClientPolicy dev = new ClientPolicy(Duration.ofMinutes(23 * 60), false);

  private static RegisteredClient.Builder spa() {
    return RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId("spa")
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
        .redirectUri("https://admin.example.com/callback")
        .scope("openid")
        .clientSettings(ClientSettings.builder().requireProofKey(true).build())
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5))
            .refreshTokenTimeToLive(Duration.ofDays(7)).reuseRefreshTokens(false).build());
  }

  @Test
  void aWellFormedPublicClientPasses() {
    assertThat(prod.violations(spa().build())).isEmpty();
  }

  @Test
  void aZaloMiniAppExchangeClientIsPublicWithThatOneGrantOnly() {
    RegisteredClient.Builder miniApp = RegisteredClient.withId("2").clientId("mini")
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE)
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(15)).build());
    assertThat(prod.violations(miniApp.build())).isEmpty();

    assertThat(prod.violations(miniApp.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).build()))
        .anyMatch(p -> p.contains("no other grant"));
    RegisteredClient confidential = RegisteredClient.withId("3").clientId("mini2").clientSecret("{bcrypt}x")
        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
        .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE).build();
    assertThat(prod.violations(confidential)).anyMatch(p -> p.contains("token-exchange client is public"));
  }

  @Test
  void aWellFormedConfidentialMachineClientPasses() {
    RegisteredClient pos = RegisteredClient.withId("1").clientId("pos")
        .clientSecret("{bcrypt}x").clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).scope("pos").build();
    assertThat(prod.violations(pos)).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"https://app.example.com/cb", "http://127.0.0.1:53211/cb", "http://[::1]:4000/cb",
      "com.mnd.market://callback"})
  void exactSafeRedirectUrisPass(String uri) {
    assertThat(prod.violations(spa().redirectUris(set -> { set.clear(); set.add(uri); }).build())).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = {"http://app.example.com/cb", "https://app.example.com/*", "https://*.example.com/cb", "/relative", "javascript:alert(1)", "data:text/html,x", "myapp://cb",
      "http://localhost:5173/cb", "file:///etc/passwd", "https://user:pw@app.example.com/cb"})
  void unsafeRedirectUrisAreRefusedWithProd(String uri) {
    assertThat(prod.violations(spa().redirectUris(set -> { set.clear(); set.add(uri); }).build())).isNotEmpty();
  }

  @Test
  void localhostIsAllowedOutsideProdOnly() {
    RegisteredClient client = spa().redirectUris(set -> { set.clear(); set.add("http://localhost:5173/cb"); }).build();
    assertThat(dev.violations(client)).isEmpty();
    assertThat(prod.violations(client)).isNotEmpty();
  }

  @Test
  void pkceIsRequiredForEveryAuthorizationCodeClient() {
    assertThat(prod.violations(spa().clientSettings(ClientSettings.builder().requireProofKey(false).build()).build()))
        .anyMatch(problem -> problem.contains("PKCE"));
  }

  @Test
  void refreshTokensMustRotateAndBeBounded() {
    assertThat(prod.violations(spa().tokenSettings(TokenSettings.builder().reuseRefreshTokens(true).build()).build()))
        .anyMatch(problem -> problem.contains("rotate"));
    assertThat(prod.violations(spa().tokenSettings(TokenSettings.builder().reuseRefreshTokens(false)
        .refreshTokenTimeToLive(Duration.ofDays(31)).build()).build()))
        .anyMatch(problem -> problem.contains("refresh token lifetime"));
  }

  @Test
  void accessTokensCannotOutliveTheKeyRetention() {
    ClientPolicy shortRetention = new ClientPolicy(ClientPolicy.maxAccessTokenTtl(Duration.ofMinutes(31)), true);
    assertThat(ClientPolicy.maxAccessTokenTtl(Duration.ofMinutes(31))).isEqualTo(Duration.ofSeconds(31 * 60 - 60));
    assertThat(ClientPolicy.maxAccessTokenTtl(Duration.ofHours(24))).isEqualTo(Duration.ofHours(1));
    assertThat(shortRetention.violations(spa().tokenSettings(TokenSettings.builder().reuseRefreshTokens(false)
        .accessTokenTimeToLive(Duration.ofMinutes(31)).build()).build()))
        .anyMatch(problem -> problem.contains("access token lifetime"));
  }

  @Test
  void grantsSecretsAndPublicClientsAreChecked() {
    RegisteredClient password = spa().authorizationGrantType(new AuthorizationGrantType("password")).build();
    assertThat(prod.violations(password)).anyMatch(problem -> problem.contains("'password'"));
    RegisteredClient publicWithSecret = spa().clientSecret("{bcrypt}x").build();
    assertThat(prod.violations(publicWithSecret)).anyMatch(problem -> problem.contains("no secret"));
    RegisteredClient publicMachine = spa().authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).build();
    assertThat(prod.violations(publicMachine)).anyMatch(problem -> problem.contains("client_credentials"));  }
}
