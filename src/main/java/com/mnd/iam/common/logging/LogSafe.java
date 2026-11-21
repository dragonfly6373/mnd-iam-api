package com.mnd.iam.common.logging;

/**
 * Makes caller-influenced values safe for one log line: control characters (CR, LF, tabs, ...) are
 * replaced, so a value cannot forge extra lines, and length is capped. Use it for opaque ids taken
 * from requests or tokens. It is not masking: never pass personal data or secrets
 * ({@link LogMasking}).
 */
public final class LogSafe {

  static final int MAX_ID_LENGTH = 64;

  private LogSafe() {}

  /** The id with control characters replaced by {@code _}, cut to 64 characters; null stays null. */
  public static String id(String value) {
    if (value == null) {
      return null;
    }
    StringBuilder safe = new StringBuilder(Math.min(value.length(), MAX_ID_LENGTH + 1));
    for (int i = 0; i < value.length() && safe.length() < MAX_ID_LENGTH; i++) {
      char c = value.charAt(i);
      safe.append(Character.isISOControl(c) || c == ' ' || c == ' ' ? '_' : c);
    }
    return value.length() > MAX_ID_LENGTH ? safe.append('…').toString() : safe.toString();
  }
}
