package com.mnd.iam.common.config.logging;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.LoggingEvent;
import org.slf4j.Marker;

/** Builds Logback events for unit tests without a configured logging system. */
final class LogEvents {

  private static final LoggerContext CONTEXT = new LoggerContext();

  private LogEvents() {}

  static LoggingEvent event(String logger, Level level, Marker marker, String message, Throwable error) {
    LoggingEvent event = new LoggingEvent(
        LogEvents.class.getName(), CONTEXT.getLogger(logger), level, message, error, null);
    if (marker != null) {
      event.addMarker(marker);
    }
    event.setThreadName("test-thread");
    return event;
  }

  static LoggingEvent event(String logger, Level level, Marker marker) {
    return event(logger, level, marker, "message", null);
  }
}
