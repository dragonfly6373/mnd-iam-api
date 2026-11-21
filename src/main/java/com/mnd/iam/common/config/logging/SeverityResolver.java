package com.mnd.iam.common.config.logging;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.spi.ILoggingEvent;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.common.logging.SeverityMarkers;
import java.util.List;
import org.slf4j.Marker;

/**
 * Resolves the severity of a Logback event (same rules as mnd-store-api):
 *
 * <ul>
 *   <li>Base level: {@code TRACE}/{@code DEBUG} → {@code DEBUG}, {@code INFO} → {@code INFO},
 *       {@code WARN} → {@code WARNING}, {@code ERROR} → {@code ERROR}. Third-party loggers carry
 *       no marker and map this way.
 *   <li>Severity marker: the higher of the marker's severity and the base level wins.
 *   <li>{@code DEFAULT} marker: {@code DEFAULT} on {@code INFO} or below; otherwise the base level
 *       wins. It is the only marker that can lower a severity.
 *   <li>Audit loggers without a marker: {@code INFO} becomes {@code NOTICE}.
 * </ul>
 */
public final class SeverityResolver {

  private SeverityResolver() {}

  public static Severity resolve(ILoggingEvent event) {
    Severity base = fromLevel(event.getLevel());
    Severity marked = markedSeverity(event.getMarkerList());
    if (marked == Severity.DEFAULT) {
      return base.isAtLeast(Severity.WARNING) ? base : Severity.DEFAULT;
    }
    if (marked != null) {
      return Severity.max(base, marked);
    }
    if (base == Severity.INFO && AuditLoggers.isAudit(event.getLoggerName())) {
      return Severity.NOTICE;
    }
    return base;
  }

  static Severity fromLevel(Level level) {
    if (level == null) {
      return Severity.DEFAULT;
    }
    return switch (level.toInt()) {
      case Level.TRACE_INT, Level.DEBUG_INT -> Severity.DEBUG;
      case Level.INFO_INT -> Severity.INFO;
      case Level.WARN_INT -> Severity.WARNING;
      case Level.ERROR_INT -> Severity.ERROR;
      default -> Severity.DEFAULT;
    };
  }

  private static Severity markedSeverity(List<Marker> markers) {
    if (markers == null || markers.isEmpty()) {
      return null;
    }
    Severity highest = null;
    for (Marker marker : markers) {
      Severity severity = SeverityMarkers.severityOf(marker);
      if (severity != null) {
        highest = highest == null ? severity : Severity.max(highest, severity);
      }
    }
    return highest;
  }
}
