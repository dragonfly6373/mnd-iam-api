package com.mnd.iam.domain.sso.config;

import com.mnd.iam.domain.sso.service.SigningKeyRing;
import com.mnd.iam.domain.sso.service.SigningKeyUnavailableException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

/**
 * Signs access and ID tokens with the active key only, its {@code kid} in the header (E03-T02,
 * F33, F34). JWKS publishes several keys, and the module's encoder refuses to choose among them.
 *
 * <p>Without a usable active key, the token endpoint gets the OAuth2 error
 * {@code temporarily_unavailable}, which {@link TokenErrorResponseHandler} answers with {@code 503}
 * (OD4-A, F32, F36); the key ring has already logged the {@code ALERT}.
 */
final class ActiveKeyJwtEncoder implements JwtEncoder {

  static final OAuth2Error UNAVAILABLE = new OAuth2Error(OAuth2ErrorCodes.TEMPORARILY_UNAVAILABLE,
      "The authorization server cannot sign tokens right now. Try again later.", null);

  private record Signer(String kid, NimbusJwtEncoder encoder) {}

  private final SigningKeyRing ring;
  private final AtomicReference<Signer> signer = new AtomicReference<>();

  ActiveKeyJwtEncoder(SigningKeyRing ring) {
    this.ring = ring;
  }

  @Override
  public Jwt encode(JwtEncoderParameters parameters) {
    RSAKey key;
    try {
      key = ring.activeKey();
    } catch (SigningKeyUnavailableException e) {
      throw new OAuth2AuthenticationException(UNAVAILABLE);
    }
    JwsHeader requested = parameters.getJwsHeader();
    JwsHeader header = (requested == null ? JwsHeader.with(SignatureAlgorithm.RS256) : JwsHeader.from(requested))
        .keyId(key.getKeyID())
        .build();
    return signerFor(key).encode(JwtEncoderParameters.from(header, parameters.getClaims()));
  }

  private NimbusJwtEncoder signerFor(RSAKey key) {
    Signer current = signer.get();
    if (current == null || !current.kid().equals(key.getKeyID())) {
      current = new Signer(key.getKeyID(), new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(key))));
      signer.set(current);
    }
    return current.encoder();
  }
}
