package com.mnd.iam.domain.mfa.service;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Locale;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The primitives of the TOTP factor, byte-compatible with store-api's {@code MfaService} so that copied factors and
 * recovery codes keep working: RFC 6238 (HMAC-SHA1, six digits, 30 s), Base32 secrets, AES-256-GCM secret storage
 * ({@code base64url(iv).base64url(ciphertext)}, key = SHA-256 of the configured secret), and recovery-code hashes
 * (Base64url of SHA-256 of the normalized code).
 */
final class TotpCodec {

  static final int STEP_SECONDS = 30;
  private static final char[] BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".toCharArray();
  private static final SecureRandom RANDOM = new SecureRandom();

  private final SecretKeySpec key;

  TotpCodec(String encryptionSecret) {
    this.key = encryptionSecret.getBytes(StandardCharsets.UTF_8).length < 32 ? null : new SecretKeySpec(sha256(
        encryptionSecret.getBytes(StandardCharsets.UTF_8)), "AES");
  }

  boolean configured() {
    return key != null;
  }

  static String newSecret() {
    byte[] bytes = new byte[20];
    RANDOM.nextBytes(bytes);
    return encodeBase32(bytes);
  }

  static String newRecoveryCode() {
    byte[] bytes = new byte[16];
    RANDOM.nextBytes(bytes);
    return encodeBase32(bytes);
  }

  /** The accepted counter for {@code code}, or -1: one step of drift either way, strictly after {@code lastCounter}. */
  static long matchingCounter(String secret, String code, long epochSeconds, long lastCounter) {
    if (code == null || !code.matches("[0-9]{6}")) {
      return -1;
    }
    long current = epochSeconds / STEP_SECONDS;
    long accepted = -1;
    for (long counter = Math.max(0, current - 1); counter <= current + 1; counter++) {
      if (counter > lastCounter && MessageDigest.isEqual(totp(secret, counter).getBytes(StandardCharsets.US_ASCII),
          code.getBytes(StandardCharsets.US_ASCII))) {
        accepted = Math.max(accepted, counter);
      }
    }
    return accepted;
  }

  static String totp(String secret, long counter) {
    try {
      Mac mac = Mac.getInstance("HmacSHA1");
      mac.init(new SecretKeySpec(decodeBase32(secret), "HmacSHA1"));
      byte[] digest = mac.doFinal(ByteBuffer.allocate(Long.BYTES).putLong(counter).array());
      int offset = digest[digest.length - 1] & 0x0f;
      int binary = ((digest[offset] & 0x7f) << 24) | ((digest[offset + 1] & 0xff) << 16)
          | ((digest[offset + 2] & 0xff) << 8) | (digest[offset + 3] & 0xff);
      return String.format(Locale.ROOT, "%06d", binary % 1_000_000);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("TOTP cryptography is unavailable", e);
    }
  }

  String encrypt(String plaintext) {
    try {
      byte[] iv = new byte[12];
      RANDOM.nextBytes(iv);
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
      byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(iv) + "."
          + Base64.getUrlEncoder().withoutPadding().encodeToString(encrypted);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Unable to encrypt MFA factor secret", e);
    }
  }

  String decrypt(String value) {
    try {
      String[] parts = value.split("\\.", -1);
      if (parts.length != 2) {
        throw new IllegalArgumentException("Encrypted MFA secret has invalid format");
      }
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, Base64.getUrlDecoder().decode(parts[0])));
      return new String(cipher.doFinal(Base64.getUrlDecoder().decode(parts[1])), StandardCharsets.UTF_8);
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      throw new IllegalStateException("Unable to decrypt MFA factor secret", e);
    }
  }

  static String normalizeRecoveryCode(String code) {
    return code.replace("-", "").replace(" ", "").toUpperCase(Locale.ROOT);
  }

  static String hashRecoveryCode(String code) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(
        sha256(normalizeRecoveryCode(code).getBytes(StandardCharsets.US_ASCII)));
  }

  private static byte[] sha256(byte[] input) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(input);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is unavailable", e);
    }
  }

  static String encodeBase32(byte[] input) {
    StringBuilder result = new StringBuilder((input.length * 8 + 4) / 5);
    int buffer = 0;
    int bits = 0;
    for (byte value : input) {
      buffer = (buffer << 8) | (value & 0xff);
      bits += 8;
      while (bits >= 5) {
        result.append(BASE32[(buffer >> (bits - 5)) & 0x1f]);
        bits -= 5;
      }
    }
    if (bits > 0) {
      result.append(BASE32[(buffer << (5 - bits)) & 0x1f]);
    }
    return result.toString();
  }

  static byte[] decodeBase32(String encoded) {
    String normalized = encoded.replace("=", "").toUpperCase(Locale.ROOT);
    byte[] decoded = new byte[normalized.length() * 5 / 8];
    int buffer = 0;
    int bits = 0;
    int index = 0;
    for (int i = 0; i < normalized.length(); i++) {
      int value = new String(BASE32).indexOf(normalized.charAt(i));
      if (value < 0) {
        throw new IllegalArgumentException("Invalid Base32 secret");
      }
      buffer = (buffer << 5) | value;
      bits += 5;
      if (bits >= 8) {
        decoded[index++] = (byte) ((buffer >> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    return decoded;
  }
}
