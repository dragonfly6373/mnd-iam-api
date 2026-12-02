package com.mnd.iam.domain.sso.config;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.sso.service.TokenRevocationContract;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.util.StringUtils;

/**
 * How chain 3 reads this service's own access tokens (E03-T08): signature against the published keys, this issuer,
 * expiry, and a {@code claims_version} claim (only access tokens have it, so an ID token is not accepted as a bearer
 * credential). The principal gets {@link #PERSON} for a token of a person, {@link #MACHINE} for a client-credentials
 * token ({@code client_kind}), and {@code SCOPE_*} for its scopes. A person's token issued before the identity's
 * revocation cutoff is refused ({@link TokenRevocationContract}, plan R3).
 */
final class RestApiJwt {

  /** Authority of a token issued to a person. */
  static final String PERSON = "ROLE_IDENTITY";
  /** Authority of a token issued to a machine client. */
  static final String MACHINE = "ROLE_MACHINE";

  private static final Logger log = LoggerFactory.getLogger(RestApiJwt.class);

  private RestApiJwt() {}

  static JwtDecoder decoder(JWKSource<SecurityContext> keys, String issuer) {
    DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
    processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, keys));
    NimbusJwtDecoder decoder = new NimbusJwtDecoder(processor);
    OAuth2TokenValidator<Jwt> accessToken = jwt -> jwt.hasClaim("claims_version")
        ? OAuth2TokenValidatorResult.success()
        : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "not an access token", null));
    decoder.setJwtValidator(new org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator<>(
        JwtValidators.createDefaultWithIssuer(issuer), accessToken));
    return decoder;
  }

  static Converter<Jwt, AbstractAuthenticationToken> converter(TokenRevocationContract revocation) {
    return jwt -> {
      boolean machine = StringUtils.hasText(jwt.getClaimAsString("client_kind"));
      if (!machine && jwt.getIssuedAt() != null && revocation.isAccessTokenRevoked(jwt.getSubject(), jwt.getIssuedAt())) {
        log.warn("sso.rest.token.rejected reason=revoked identity={}", LogSafe.id(jwt.getSubject()));
        throw new InvalidBearerTokenException("The access token was revoked");
      }
      List<GrantedAuthority> authorities = new ArrayList<>();
      authorities.add(new SimpleGrantedAuthority(machine ? MACHINE : PERSON));
      List<String> scopes = jwt.getClaimAsStringList("scope");
      if (scopes != null) {
        scopes.forEach(scope -> authorities.add(new SimpleGrantedAuthority("SCOPE_" + scope)));
      }
      return new JwtAuthenticationToken(jwt, authorities, jwt.getSubject());
    };
  }
}
