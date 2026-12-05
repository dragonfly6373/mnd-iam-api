package com.mnd.iam.domain.sso.config;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.domain.sso.service.BrowserClientContract;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;

/** Refresh-token lifetime: the idle limit per token, and for a refresh-token client the absolute end of the chain (user decision 2026-12-05, item 11). */
class RotatingRefreshTokenGeneratorTest {

  private static final Instant NOW = Instant.parse("2026-12-05T10:00:00Z");
  private static final Duration IDLE = Duration.ofHours(8);
  private static final Duration ABSOLUTE = Duration.ofDays(7);

  private static RegisteredClient client(boolean refreshSetting) {
    return RegisteredClient.withId("id").clientId("market-web")
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
        .redirectUri("https://shop.example.com/cb")
        .clientSettings(ClientSettings.builder().setting(BrowserClientContract.REFRESH_TOKENS_SETTING, refreshSetting).build())
        .tokenSettings(TokenSettings.builder().refreshTokenTimeToLive(IDLE).reuseRefreshTokens(false).build())
        .build();
  }

  private static OAuth2Authorization authorizationStartedAt(RegisteredClient client, Instant codeIssuedAt) {
    return OAuth2Authorization.withRegisteredClient(client).principalName("p")
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .token(new OAuth2AuthorizationCode("code", codeIssuedAt, codeIssuedAt.plusSeconds(300)),
            metadata -> metadata.putAll(Map.of()))
        .build();
  }

  private static OAuth2RefreshToken generate(RegisteredClient client, OAuth2Authorization authorization, Instant now) {
    var generator = new TokenGeneratorConfiguration.RotatingRefreshTokenGenerator(ABSOLUTE,
        Clock.fixed(now, ZoneOffset.UTC));
    var context = DefaultOAuth2TokenContext.builder().registeredClient(client).authorization(authorization)
        .tokenType(OAuth2TokenType.REFRESH_TOKEN).authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN).build();
    return generator.generate(context);
  }

  @Test
  void aFreshTokenLivesForTheIdleLimit() {
    RegisteredClient client = client(true);
    OAuth2RefreshToken token = generate(client, authorizationStartedAt(client, NOW), NOW);
    assertThat(token.getExpiresAt()).isEqualTo(NOW.plus(IDLE));
  }

  @Test
  void aRotationNearTheEndOfTheChainIsCappedAtTheAbsoluteLifetime() {
    RegisteredClient client = client(true);
    Instant start = NOW.minus(ABSOLUTE).plus(Duration.ofHours(2));
    OAuth2RefreshToken token = generate(client, authorizationStartedAt(client, start), NOW);
    assertThat(token.getExpiresAt()).isEqualTo(start.plus(ABSOLUTE)).isEqualTo(NOW.plusSeconds(2 * 3600));
  }

  @Test
  void aClientWithoutTheRefreshSettingKeepsItsOwnLifetimeWhateverTheChainAge() {
    RegisteredClient client = client(false);
    Instant start = NOW.minus(ABSOLUTE).plus(Duration.ofHours(2));
    OAuth2RefreshToken token = generate(client, authorizationStartedAt(client, start), NOW);
    assertThat(token.getExpiresAt()).isEqualTo(NOW.plus(IDLE));
  }
}
