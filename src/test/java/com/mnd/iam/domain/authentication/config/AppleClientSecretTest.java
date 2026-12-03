package com.mnd.iam.domain.authentication.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import org.junit.jupiter.api.Test;

/** E03-T12: Apple's client secret is an ES256 JWT with Apple's claims, from a key generated here. */
class AppleClientSecretTest {

  static KeyPair ec(String curve) throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec(curve));
    return generator.generateKeyPair();
  }

  static String pem(KeyPair pair) {
    return "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(
        pair.getPrivate().getEncoded()) + "\n-----END PRIVATE KEY-----";
  }

  private final Clock clock = Clock.fixed(Instant.parse("2026-12-03T10:00:00Z"), ZoneOffset.UTC);

  @Test
  void mintsAnEs256JwtWithTheClaimsAppleExpects() throws Exception {
    KeyPair pair = ec("secp256r1");
    String jwt = new AppleClientSecret("TEAM123456", "KEY1234567", "com.example.web", pem(pair), clock).mint();

    SignedJWT parsed = SignedJWT.parse(jwt);
    assertThat(parsed.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
    assertThat(parsed.getHeader().getKeyID()).isEqualTo("KEY1234567");
    assertThat(parsed.verify(new ECDSAVerifier((ECPublicKey) pair.getPublic()))).isTrue();
    assertThat(parsed.getJWTClaimsSet().getIssuer()).isEqualTo("TEAM123456");
    assertThat(parsed.getJWTClaimsSet().getSubject()).isEqualTo("com.example.web");
    assertThat(parsed.getJWTClaimsSet().getAudience()).containsExactly("https://appleid.apple.com");
    assertThat(parsed.getJWTClaimsSet().getIssueTime().toInstant()).isEqualTo(clock.instant());
    assertThat(parsed.getJWTClaimsSet().getExpirationTime().toInstant()).isEqualTo(clock.instant().plusSeconds(300));
  }

  @Test
  void acceptsBareBase64AndEscapedNewlines() throws Exception {
    KeyPair pair = ec("secp256r1");
    String bare = Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded());
    String escaped = pem(pair).replace("\n", "\\n");
    assertThat(SignedJWT.parse(new AppleClientSecret("T", "K", "c", bare, clock).mint()).verify(
        new ECDSAVerifier((ECPublicKey) pair.getPublic()))).isTrue();
    assertThat(SignedJWT.parse(new AppleClientSecret("T", "K", "c", escaped, clock).mint()).verify(
        new ECDSAVerifier((ECPublicKey) pair.getPublic()))).isTrue();
  }

  @Test
  void refusesAWrongCurveOrGarbageWithoutEchoingTheKey() throws Exception {
    String p384 = pem(ec("secp384r1"));
    assertThatThrownBy(() -> AppleClientSecret.parse(p384)).isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("IAM_APPLE_PRIVATE_KEY").hasMessageNotContaining(p384.substring(40, 80));
    assertThatThrownBy(() -> AppleClientSecret.parse("not a key at all")).isInstanceOf(IllegalStateException.class)
        .hasMessageNotContaining("not a key");
  }
}
