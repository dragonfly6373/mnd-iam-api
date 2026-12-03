package com.mnd.iam.domain.authentication.config;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Date;

/**
 * Apple's client secret is a short-lived JWT signed with the team's ES256 key (E03-T12): {@code iss} = team id,
 * {@code sub} = the Services id (the client id), {@code aud} = {@code https://appleid.apple.com}, header {@code kid} =
 * the key id. A fresh one is minted for each token request, valid for five minutes (Apple's limit is six months).
 * The key is held in memory only; it and the JWT are never logged.
 */
final class AppleClientSecret {

  static final String AUDIENCE = "https://appleid.apple.com";
  private static final Duration LIFETIME = Duration.ofMinutes(5);

  private final String teamId;
  private final String keyId;
  private final String clientId;
  private final ECPrivateKey key;
  private final Clock clock;

  AppleClientSecret(String teamId, String keyId, String clientId, String privateKey, Clock clock) {
    this.teamId = teamId;
    this.keyId = keyId;
    this.clientId = clientId;
    this.key = parse(privateKey);
    this.clock = clock;
  }

  /** @return a signed JWT valid from now for five minutes */
  String mint() {
    Date now = Date.from(clock.instant());
    try {
      JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(teamId).subject(clientId).audience(AUDIENCE)
          .issueTime(now).expirationTime(Date.from(clock.instant().plus(LIFETIME))).build();
      SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(keyId).build(), claims);
      jwt.sign(new ECDSASigner(key));
      return jwt.serialize();
    } catch (JOSEException e) {
      throw new IllegalStateException("The Apple client secret could not be signed (check IAM_APPLE_PRIVATE_KEY)");
    }
  }

  /** PKCS#8 as PEM (real or {@code \n}-escaped line breaks) or bare Base64; an EC P-256 key. */
  static ECPrivateKey parse(String text) {
    try {
      String body = text.replace("\\n", "\n").replaceAll("-----(BEGIN|END)[A-Z ]*-----", "").replaceAll("\\s+", "");
      PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(body));
      ECPrivateKey parsed = (ECPrivateKey) KeyFactory.getInstance("EC").generatePrivate(spec);
      if (parsed.getParams().getOrder().bitLength() != 256) {
        throw new IllegalArgumentException("not a P-256 key");
      }
      return parsed;
    } catch (GeneralSecurityException | IllegalArgumentException | ClassCastException e) {
      // The cause may echo key material in its message; keep it out.
      throw new IllegalStateException("IAM_APPLE_PRIVATE_KEY is not a PKCS#8 EC P-256 private key");
    }
  }
}
