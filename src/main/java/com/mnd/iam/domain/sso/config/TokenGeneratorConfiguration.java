package com.mnd.iam.domain.sso.config;

import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.keygen.Base64StringKeyGenerator;
import org.springframework.security.crypto.keygen.StringKeyGenerator;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2AccessTokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;

/**
 * Token generation of chain 1 (E03-T04): the library's JWT and access-token generators, and a refresh
 * token generator that also serves public clients. The library withholds refresh tokens from public
 * authorization-code clients; the browser and mobile apps of this platform are exactly those, and
 * {@code ClientPolicy} makes every refresh-capable client rotate its refresh token, which is the
 * condition OAuth 2.1 §4.3.1 sets for refresh tokens of public clients. Reuse of a rotated-out token
 * revokes the whole authorization ({@code DigestingAuthorizationService}).
 *
 * <p>A {@code JwtEncodingContext} customizer bean (the claims of E03-T05) is applied to access and ID
 * tokens when one exists.
 */
@Configuration(proxyBeanMethods = false)
public class TokenGeneratorConfiguration {

  @Bean
  OAuth2TokenGenerator<? extends OAuth2Token> tokenGenerator(JwtEncoder jwtEncoder,
      ObjectProvider<OAuth2TokenCustomizer<JwtEncodingContext>> jwtCustomizer) {
    JwtGenerator jwt = new JwtGenerator(jwtEncoder);
    jwtCustomizer.ifAvailable(jwt::setJwtCustomizer);
    return new DelegatingOAuth2TokenGenerator(jwt, new OAuth2AccessTokenGenerator(), new RotatingRefreshTokenGenerator());
  }

  /** 96 random bytes, Base64url; the lifetime is the client's {@code refreshTokenTimeToLive}. */
  static final class RotatingRefreshTokenGenerator implements OAuth2TokenGenerator<OAuth2RefreshToken> {

    private final StringKeyGenerator keys = new Base64StringKeyGenerator(Base64.getUrlEncoder().withoutPadding(), 96);
    private final Clock clock = Clock.systemUTC();

    @Override
    public OAuth2RefreshToken generate(OAuth2TokenContext context) {
      if (!OAuth2TokenType.REFRESH_TOKEN.equals(context.getTokenType())) {
        return null;
      }
      Instant issuedAt = clock.instant();
      Instant expiresAt = issuedAt.plus(context.getRegisteredClient().getTokenSettings().getRefreshTokenTimeToLive());
      return new OAuth2RefreshToken(keys.generateKey(), issuedAt, expiresAt);
    }
  }
}
