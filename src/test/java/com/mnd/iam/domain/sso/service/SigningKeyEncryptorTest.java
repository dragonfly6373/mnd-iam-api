package com.mnd.iam.domain.sso.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.sso.service.SigningKeyEncryptor.DecryptionException;
import com.mnd.iam.domain.sso.service.SigningKeyEncryptor.Failure;
import com.mnd.iam.testsupport.LogCapture;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

/** E03-T02 OD1-A: AES-256-GCM under the KEK, bound to kid and alg, and the check of the KEK. */
class SigningKeyEncryptorTest {

  private static final String LOGGER = SigningKeyEncryptor.class.getName();
  private static final String KEK_A = Base64.getEncoder().encodeToString(bytes(32, 1));
  private static final String KEK_B = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes(32, 9));
  private static final byte[] PLAINTEXT = "pkcs8-private-key-bytes".getBytes(StandardCharsets.US_ASCII);

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Test
  void roundTripsUnderTheSameKekKidAndAlg() throws DecryptionException {
    SigningKeyEncryptor encryptor = new SigningKeyEncryptor(KEK_A);
    byte[] sealed = encryptor.encrypt("kid-1", "RS256", PLAINTEXT);
    assertThat(sealed).hasSize(SigningKeyEncryptor.NONCE_BYTES + PLAINTEXT.length + 16);
    assertThat(new String(sealed, StandardCharsets.ISO_8859_1)).doesNotContain("pkcs8-private-key-bytes");
    assertThat(encryptor.decrypt("kid-1", "RS256", encryptor.fingerprint(), sealed)).isEqualTo(PLAINTEXT);
    logs.assertLogged(Severity.INFO, LOGGER, "sso.signing_key_encryption.configured algorithm=AES-256-GCM");
    logs.assertNotContains(KEK_A, "pkcs8-private-key-bytes");
  }

  @Test
  void eachEncryptionUsesAFreshNonce() {
    SigningKeyEncryptor encryptor = new SigningKeyEncryptor(KEK_A);
    assertThat(encryptor.encrypt("kid-1", "RS256", PLAINTEXT)).isNotEqualTo(encryptor.encrypt("kid-1", "RS256", PLAINTEXT));
  }

  @Test
  void anotherKekIsReportedAsAMismatchFromItsFingerprint() {
    SigningKeyEncryptor a = new SigningKeyEncryptor(KEK_A);
    SigningKeyEncryptor b = new SigningKeyEncryptor(KEK_B);
    byte[] sealed = a.encrypt("kid-1", "RS256", PLAINTEXT);
    assertThat(a.fingerprint()).hasSize(SigningKeyEncryptor.FINGERPRINT_BYTES).isNotEqualTo(b.fingerprint());
    assertThat(b.isCurrentKey(a.fingerprint())).isFalse();
    assertThatThrownBy(() -> b.decrypt("kid-1", "RS256", a.fingerprint(), sealed))
        .isInstanceOfSatisfying(DecryptionException.class,
            e -> assertThat(e.failure()).isEqualTo(Failure.KEY_ENCRYPTION_KEY_MISMATCH));
    // Even with a forged fingerprint, the tag does not verify under another KEK.
    assertThatThrownBy(() -> b.decrypt("kid-1", "RS256", b.fingerprint(), sealed))
        .isInstanceOfSatisfying(DecryptionException.class,
            e -> assertThat(e.failure()).isEqualTo(Failure.UNDECRYPTABLE));
  }

  @Test
  void aCiphertextCopiedToAnotherKidOrAlgDoesNotDecrypt() {
    SigningKeyEncryptor encryptor = new SigningKeyEncryptor(KEK_A);
    byte[] sealed = encryptor.encrypt("kid-1", "RS256", PLAINTEXT);
    assertThatThrownBy(() -> encryptor.decrypt("kid-2", "RS256", encryptor.fingerprint(), sealed))
        .isInstanceOfSatisfying(DecryptionException.class, e -> assertThat(e.failure()).isEqualTo(Failure.UNDECRYPTABLE));
    assertThatThrownBy(() -> encryptor.decrypt("kid-1", "RS384", encryptor.fingerprint(), sealed))
        .isInstanceOf(DecryptionException.class);
  }

  @Test
  void aDamagedOrTruncatedCiphertextDoesNotDecrypt() {
    SigningKeyEncryptor encryptor = new SigningKeyEncryptor(KEK_A);
    byte[] sealed = encryptor.encrypt("kid-1", "RS256", PLAINTEXT);
    sealed[sealed.length - 1] ^= 1;
    assertThatThrownBy(() -> encryptor.decrypt("kid-1", "RS256", encryptor.fingerprint(), sealed))
        .isInstanceOf(DecryptionException.class);
    assertThatThrownBy(() -> encryptor.decrypt("kid-1", "RS256", encryptor.fingerprint(), new byte[20]))
        .isInstanceOf(DecryptionException.class);
    assertThatThrownBy(() -> encryptor.decrypt("kid-1", "RS256", encryptor.fingerprint(), null))
        .isInstanceOf(DecryptionException.class);
  }

  @ParameterizedTest
  @NullAndEmptySource
  @ValueSource(strings = {"   ", "not base64 !", "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHw==",
      "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAh"})
  void startupFailsOnAMissingMalformedOrWrongLengthKek(String kek) {
    assertThatThrownBy(() -> new SigningKeyEncryptor(kek))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("Signing key encryption key is invalid: IAM_SIGNING_KEY_ENCRYPTION_KEY");
    logs.assertLogged(Severity.ERROR, LOGGER, "sso.startup.problem detail=\"IAM_SIGNING_KEY_ENCRYPTION_KEY");
    logs.assertLogged(Severity.CRITICAL, LOGGER,
        "sso.startup.failed problems=1 reason=invalidSigningKeyEncryptionKey action=fixAndRestart");
    if (kek != null && !kek.isBlank()) {
      logs.assertNotContains(kek.strip());
    }
  }

  private static byte[] bytes(int length, int start) {
    byte[] bytes = new byte[length];
    for (int i = 0; i < length; i++) {
      bytes[i] = (byte) (start + i);
    }
    return bytes;
  }
}
