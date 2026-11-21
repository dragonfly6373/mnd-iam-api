package com.mnd.iam.common.logging;

import java.util.Arrays;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * The nine Google Cloud Logging severities: the service's severity model (CONTEXT §1). Numeric
 * values match GCP {@code LogSeverity}.
 *
 * <p>Code emits {@link #DEBUG}, {@link #INFO}, {@link #WARNING}, and {@link #ERROR} with the plain
 * SLF4J methods. The other five use a {@link SeverityMarkers} marker on their base level:
 * {@code DEFAULT} and {@code NOTICE} on {@code info}; {@code CRITICAL}, {@code ALERT}, and
 * {@code EMERGENCY} on {@code error}.
 */
public enum Severity {
  DEFAULT(0),
  DEBUG(100),
  INFO(200),
  NOTICE(300),
  WARNING(400),
  ERROR(500),
  CRITICAL(600),
  ALERT(700),
  EMERGENCY(800);

  private final int value;

  Severity(int value) {
    this.value = value;
  }

  /** The GCP {@code LogSeverity} number. */
  public int value() {
    return value;
  }

  public boolean isAtLeast(Severity other) {
    return value >= other.value;
  }

  public static Severity max(Severity first, Severity second) {
    return first.value >= second.value ? first : second;
  }

  /**
   * Parses a severity name, ignoring case and surrounding whitespace.
   *
   * @throws IllegalArgumentException naming the allowed values when the input is not one of them
   */
  public static Severity parse(String text) {
    if (text != null) {
      String normalized = text.trim().toUpperCase(Locale.ROOT);
      for (Severity severity : values()) {
        if (severity.name().equals(normalized)) {
          return severity;
        }
      }
    }
    throw new IllegalArgumentException("unknown severity '" + text + "' (allowed: "
        + Arrays.stream(values()).map(Severity::name).collect(Collectors.joining(", ")) + ")");
  }
}
