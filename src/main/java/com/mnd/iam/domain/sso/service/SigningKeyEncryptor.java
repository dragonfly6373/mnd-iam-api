package com.mnd.iam.domain.sso.service;

import com.mnd.iam.common.logging.SeverityMarkers;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Encrypts signing private keys at rest (E03-T02 OD1-A): AES-256-GCM under the key-encryption key
 * {@code IAM_SIGNING_KEY_ENCRYPTION_KEY} (Base64 of exactly 32 random bytes), a random 96-bit nonce
 * per encryption, a 128-bit tag, and {@code kid} and {@code alg} as associated data, so a ciphertext
 * copied into another row does not decrypt. The stored layout is {@code nonce || ciphertext || tag}.
 *
 * <p>The fingerprint (first 8 bytes of HMAC-SHA-256 of a fixed label under the KEK) is stored with
 * each key, so a wrong KEK is told apart from a damaged row. Neither the KEK nor any plaintext is
 * ever logged.
 */
public final class SigningKeyEncryptor {

  static final int KEY_BYTES = 32;
  static final int NONCE_BYTES = 12;
  static final int TAG_BITS = 128;
  static final int FINGERPRINT_BYTES = 8;
  private static final String CIPHER = "AES/GCM/NoPadding";
  private static final byte[] FINGERPRINT_LABEL = "iam-signing-kek".getBytes(StandardCharsets.US_ASCII);
  private static final Logger log = LoggerFactory.getLogger(SigningKeyEncryptor.class);

  /** Why a stored private key cannot be used. */
  public enum Failure {
    /** The row was encrypted under another KEK. */
    KEY_ENCRYPTION_KEY_MISMATCH("keyEncryptionKeyMismatch"),
    /** The ciphertext, its associated data, or the decoded key is damaged. */
    UNDECRYPTABLE("undecryptable");

    private final String reason;

    Failure(String reason) {
      this.reason = reason;
    }

    /** The {@code reason=} value of log lines. */
    public String reason() {
      return reason;
    }
  }

  /** A stored key that cannot be decrypted; carries no key material. */
  public static final class DecryptionException extends Exception {
    private final Failure failure;

    DecryptionException(Failure failure) {
      super("signing key cannot be decrypted: " + failure.reason());
      this.failure = failure;
    }

    public Failure failure() {
      return failure;
    }
  }

  private final SecretKeySpec key;
  private final byte[] fingerprint;
  private final SecureRandom random = new SecureRandom();

  /**
   * @param base64Key the configured KEK; standard or URL-safe Base64
   * @throws IllegalStateException when the key is missing, not Base64, or not 32 bytes; startup
   *     stops after one {@code ERROR} problem line and one {@code CRITICAL} line
   */
  public SigningKeyEncryptor(String base64Key) {
    byte[] bytes = decode(base64Key);
    this.key = new SecretKeySpec(bytes, "AES");
    this.fingerprint = computeFingerprint(bytes);
    Arrays.fill(bytes, (byte) 0);
    log.info("sso.signing_key_encryption.configured algorithm=AES-256-GCM");
  }

  /** The fingerprint of the configured KEK, stored with each key. */
  public byte[] fingerprint() {
    return fingerprint.clone();
  }

  /** Whether a stored fingerprint belongs to the configured KEK (constant-time). */
  public boolean isCurrentKey(byte[] storedFingerprint) {
    return storedFingerprint != null && MessageDigest.isEqual(fingerprint, storedFingerprint);
  }

  /** {@code nonce || ciphertext || tag} of {@code plaintext}, bound to {@code kid} and {@code alg}. */
  public byte[] encrypt(String kid, String alg, byte[] plaintext) {
    byte[] nonce = new byte[NONCE_BYTES];
    random.nextBytes(nonce);
    try {
      Cipher cipher = Cipher.getInstance(CIPHER);
      cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
      cipher.updateAAD(associatedData(kid, alg));
      byte[] sealed = cipher.doFinal(plaintext);
      return ByteBuffer.allocate(NONCE_BYTES + sealed.length).put(nonce).put(sealed).array();
    } catch (GeneralSecurityException e) {
      // AES-GCM is mandatory in every JDK; reaching this means the runtime is broken.
      log.error(SeverityMarkers.CRITICAL, "sso.signing_key_encryption.failed reason={}", e.getClass().getSimpleName());
      throw new IllegalStateException("AES-GCM is not available", e);
    }
  }

  /**
   * The plaintext of a stored key. The caller wipes the returned array after use.
   *
   * @throws DecryptionException when the fingerprint is not the configured KEK's, or the
   *     ciphertext does not authenticate under {@code kid} and {@code alg}
   */
  public byte[] decrypt(String kid, String alg, byte[] storedFingerprint, byte[] stored) throws DecryptionException {
    if (!isCurrentKey(storedFingerprint)) {
      throw new DecryptionException(Failure.KEY_ENCRYPTION_KEY_MISMATCH);
    }
    if (stored == null || stored.length <= NONCE_BYTES + TAG_BITS / 8) {
      throw new DecryptionException(Failure.UNDECRYPTABLE);
    }
    try {
      Cipher cipher = Cipher.getInstance(CIPHER);
      cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, stored, 0, NONCE_BYTES));
      cipher.updateAAD(associatedData(kid, alg));
      return cipher.doFinal(stored, NONCE_BYTES, stored.length - NONCE_BYTES);
    } catch (AEADBadTagException e) {
      throw new DecryptionException(Failure.UNDECRYPTABLE);
    } catch (GeneralSecurityException e) {
      log.error(SeverityMarkers.CRITICAL, "sso.signing_key_encryption.failed reason={}", e.getClass().getSimpleName());
      throw new IllegalStateException("AES-GCM is not available", e);
    }
  }

  private static byte[] associatedData(String kid, String alg) {
    // Length-prefixed, so ("ab", "c") and ("a", "bc") differ.
    byte[] k = kid.getBytes(StandardCharsets.UTF_8);
    byte[] a = alg.getBytes(StandardCharsets.UTF_8);
    return ByteBuffer.allocate(8 + k.length + a.length).putInt(k.length).put(k).putInt(a.length).put(a).array();
  }

  private static byte[] computeFingerprint(byte[] kek) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(kek, "HmacSHA256"));
      return Arrays.copyOf(mac.doFinal(FINGERPRINT_LABEL), FINGERPRINT_BYTES);
    } catch (GeneralSecurityException e) {
      log.error(SeverityMarkers.CRITICAL, "sso.signing_key_encryption.failed reason={}", e.getClass().getSimpleName());
      throw new IllegalStateException("HMAC-SHA-256 is not available", e);
    }
  }

  private static byte[] decode(String base64Key) {
    String problem;
    byte[] bytes = null;
    if (base64Key == null || base64Key.isBlank()) {
      problem = "IAM_SIGNING_KEY_ENCRYPTION_KEY (iam.sso.signing-keys.encryption-key) is not set";
    } else {
      try {
        String trimmed = base64Key.strip();
        bytes = trimmed.contains("-") || trimmed.contains("_")
            ? Base64.getUrlDecoder().decode(trimmed)
            : Base64.getDecoder().decode(trimmed);
        problem = bytes.length != KEY_BYTES
            ? "IAM_SIGNING_KEY_ENCRYPTION_KEY decodes to " + bytes.length + " bytes; exactly " + KEY_BYTES
                + " are required"
            : null;
      } catch (IllegalArgumentException e) {
        problem = "IAM_SIGNING_KEY_ENCRYPTION_KEY is not valid Base64";
      }
    }
    if (problem != null) {
      if (bytes != null) {
        Arrays.fill(bytes, (byte) 0);
      }
      log.error("sso.startup.problem detail=\"{}\"", problem);
      // Startup stops: no token can be signed, sign-in is down for everyone.
      log.error(SeverityMarkers.CRITICAL,
          "sso.startup.failed problems=1 reason=invalidSigningKeyEncryptionKey action=fixAndRestart");
      throw new IllegalStateException("Signing key encryption key is invalid: " + problem);
    }
    return bytes;
  }
}
