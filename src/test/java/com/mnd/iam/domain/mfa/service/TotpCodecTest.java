package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class TotpCodecTest {

  /** RFC 6238 appendix B secret "12345678901234567890" in Base32. */
  private static final String RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

  @Test
  void matchesTheRfc6238VectorsForSixDigits() {
    // The RFC lists eight digits; the six-digit code is their last six.
    assertThat(TotpCodec.totp(RFC_SECRET, 59 / 30)).isEqualTo("287082");
    assertThat(TotpCodec.totp(RFC_SECRET, 1111111109L / 30)).isEqualTo("081804");
    assertThat(TotpCodec.totp(RFC_SECRET, 1234567890L / 30)).isEqualTo("005924");
  }

  @Test
  void acceptsOneStepOfDriftAndRefusesReplayAndFarCodes() {
    long now = 1111111109L;
    long counter = now / 30;
    assertThat(TotpCodec.matchingCounter(RFC_SECRET, TotpCodec.totp(RFC_SECRET, counter), now, -1)).isEqualTo(counter);
    assertThat(TotpCodec.matchingCounter(RFC_SECRET, TotpCodec.totp(RFC_SECRET, counter - 1), now, -1))
        .isEqualTo(counter - 1);
    assertThat(TotpCodec.matchingCounter(RFC_SECRET, TotpCodec.totp(RFC_SECRET, counter + 1), now, -1))
        .isEqualTo(counter + 1);
    assertThat(TotpCodec.matchingCounter(RFC_SECRET, TotpCodec.totp(RFC_SECRET, counter - 2), now, -1)).isEqualTo(-1);
    // A counter that was already accepted, or an older one, is a replay.
    assertThat(TotpCodec.matchingCounter(RFC_SECRET, TotpCodec.totp(RFC_SECRET, counter), now, counter)).isEqualTo(-1);
    assertThat(TotpCodec.matchingCounter(RFC_SECRET, TotpCodec.totp(RFC_SECRET, counter - 1), now, counter)).isEqualTo(-1);
    assertThat(TotpCodec.matchingCounter(RFC_SECRET, "12345", now, -1)).isEqualTo(-1);
    assertThat(TotpCodec.matchingCounter(RFC_SECRET, null, now, -1)).isEqualTo(-1);
  }

  @Test
  void base32RoundTripsAndSecretsAreTwentyBytes() {
    byte[] bytes = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
    assertThat(TotpCodec.encodeBase32(bytes)).isEqualTo(RFC_SECRET);
    assertThat(TotpCodec.decodeBase32(RFC_SECRET)).isEqualTo(bytes);
    assertThat(TotpCodec.decodeBase32(TotpCodec.newSecret())).hasSize(20);
    assertThat(TotpCodec.newRecoveryCode()).hasSize(26); // 128 bits in Base32
    assertThatThrownBy(() -> TotpCodec.decodeBase32("not*base32")).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void secretsAreEncryptedWithAesGcmAndOnlyTheSameSecretDecrypts() {
    TotpCodec codec = new TotpCodec("0123456789abcdef0123456789abcdef");
    String a = codec.encrypt("SECRET");
    assertThat(a).doesNotContain("SECRET").matches("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+");
    assertThat(codec.encrypt("SECRET")).isNotEqualTo(a); // a fresh IV each time
    assertThat(codec.decrypt(a)).isEqualTo("SECRET");
    assertThatThrownBy(() -> new TotpCodec("another-secret-another-secret-123456").decrypt(a))
        .isInstanceOf(IllegalStateException.class);
    assertThatThrownBy(() -> codec.decrypt(a.substring(0, a.length() - 2) + "AA"))
        .isInstanceOf(IllegalStateException.class);
    assertThat(new TotpCodec("short").configured()).isFalse();
    assertThat(codec.configured()).isTrue();
  }

  @Test
  void recoveryCodesAreNormalizedBeforeHashing() {
    assertThat(TotpCodec.hashRecoveryCode("abcd-efgh ijkl")).isEqualTo(TotpCodec.hashRecoveryCode("ABCDEFGHIJKL"));
    assertThat(TotpCodec.hashRecoveryCode("ABCDEFGHIJKL")).doesNotContain("ABCDEF").hasSize(43);
  }
}
