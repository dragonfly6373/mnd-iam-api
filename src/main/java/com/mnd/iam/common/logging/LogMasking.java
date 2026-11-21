package com.mnd.iam.common.logging;

/**
 * Masks personal data before it reaches a log line (CONTEXT §1). Never log passwords, tokens, OTP
 * codes, API-key secrets, signing keys, recovery codes, signatures, or raw bodies at all, not even
 * masked: use {@link #secret(Object)} where a placeholder is needed. Opaque ids, status codes, and
 * provider names are fine.
 */
public final class LogMasking {

  public static final String MASK = "***";

  private LogMasking() {}

  /** Keeps only the last 3 digits, for example {@code ***567}. */
  public static String phone(String phone) {
    if (phone == null || phone.isBlank()) {
      return phone;
    }
    String digits = phone.replaceAll("\\D", "");
    return digits.length() <= 3 ? MASK : MASK + digits.substring(digits.length() - 3);
  }

  /** Keeps the first character and the domain, for example {@code a***@example.vn}. */
  public static String email(String email) {
    if (email == null || email.isBlank()) {
      return email;
    }
    int at = email.indexOf('@');
    if (at <= 0) {
      return MASK;
    }
    return email.charAt(0) + MASK + email.substring(at);
  }

  /** A secret is never shown, even in part. */
  public static String secret(Object ignored) {
    return MASK;
  }
}
