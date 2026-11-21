package com.mnd.iam.domain.sso.repository;

import com.mnd.iam.common.logging.SeverityMarkers;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Keyed digest of token values for storage and lookup (E03-T01 OD1-A, CONTEXT §1): HMAC-SHA-256
 * under the server key {@code IAM_TOKEN_DIGEST_KEY}, Base64 of at least 32 random bytes. Token
 * values are never stored; a lookup digests the presented value. Changing the key makes every
 * stored authorization unreachable, so users sign in again.
 *
 * <p>Neither the key nor a token value is ever logged.
 */
public final class TokenDigester {

  static final int MIN_KEY_BYTES = 32;
  static final int DIGEST_BYTES = 32;
  private static final String ALGORITHM = "HmacSHA256";
  private static final Logger log = LoggerFactory.getLogger(TokenDigester.class);

  private final SecretKeySpec key;

  /**
   * @param base64Key the configured key; standard or URL-safe Base64
   * @throws IllegalStateException when the key is missing, not Base64, or shorter than 32 bytes;
   *     startup stops after one {@code ERROR} problem line and one {@code CRITICAL} line
   */
  public TokenDigester(String base64Key) {
    this.key = new SecretKeySpec(decode(base64Key), ALGORITHM);
    log.info("sso.token_digest.configured algorithm={}", ALGORITHM);
  }

  /** The 32-byte digest of a token value. */
  public byte[] digest(String tokenValue) {
    if (tokenValue == null || tokenValue.isEmpty()) {
      throw new IllegalArgumentException("token value is empty");
    }
    try {
      Mac mac = Mac.getInstance(ALGORITHM);
      mac.init(key);
      return mac.doFinal(tokenValue.getBytes(StandardCharsets.UTF_8));
    } catch (GeneralSecurityException e) {
      // HmacSHA256 is mandatory in every JDK; reaching this means the runtime is broken.
      log.error(SeverityMarkers.CRITICAL, "sso.token_digest.failed reason={}", e.getClass().getSimpleName());
      throw new IllegalStateException("HMAC-SHA-256 is not available", e);
    }
  }

  /** Constant-time comparison of two digests. */
  public static boolean same(byte[] a, byte[] b) {
    return a != null && b != null && MessageDigest.isEqual(a, b);
  }

  private static byte[] decode(String base64Key) {
    String problem;
    byte[] bytes = null;
    if (base64Key == null || base64Key.isBlank()) {
      problem = "IAM_TOKEN_DIGEST_KEY (iam.sso.token-digest-key) is not set";
    } else {
      try {
        String trimmed = base64Key.strip();
        bytes = trimmed.contains("-") || trimmed.contains("_")
            ? Base64.getUrlDecoder().decode(trimmed)
            : Base64.getDecoder().decode(trimmed);
        problem = bytes.length < MIN_KEY_BYTES
            ? "IAM_TOKEN_DIGEST_KEY decodes to " + bytes.length + " bytes; at least " + MIN_KEY_BYTES + " are required"
            : null;
      } catch (IllegalArgumentException e) {
        problem = "IAM_TOKEN_DIGEST_KEY is not valid Base64";
      }
    }
    if (problem != null) {
      log.error("sso.startup.problem detail=\"{}\"", problem);
      // Startup stops: no authorization can be stored or found, sign-in is down for everyone.
      log.error(SeverityMarkers.CRITICAL,
          "sso.startup.failed problems=1 reason=invalidTokenDigestKey action=fixAndRestart");
      throw new IllegalStateException("Token digest key is invalid: " + problem);
    }
    return bytes;
  }
}
