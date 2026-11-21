package com.mnd.iam.testsupport;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import ch.qos.logback.core.read.ListAppender;
import com.mnd.iam.common.config.logging.SeverityResolver;
import com.mnd.iam.common.logging.Severity;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.slf4j.LoggerFactory;

/**
 * Captures log events during a test and asserts their resolved severity (CONTEXT §4.B).
 *
 * <pre>{@code
 * @RegisterExtension final LogCapture logs = new LogCapture();
 * ...
 * logs.assertLogged(Severity.WARNING, "com.mnd.iam.health.HealthController", "health.readiness.");
 * logs.assertNotContains(rawToken, "user@example.com");
 * }</pre>
 *
 * <p>Events are captured on the root logger before appender filters, so the minimum-severity
 * filter of the console does not hide them. For each test, the {@code com.mnd.iam} and
 * {@code audit} loggers are set to {@code DEBUG} and restored afterwards, so results do not depend
 * on the logging configuration of the run.
 */
public final class LogCapture implements BeforeEachCallback, AfterEachCallback {

  private static final List<String> CAPTURED_LOGGERS = List.of("com.mnd.iam", "audit");

  private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
  private final Map<Logger, Level> previousLevels = new LinkedHashMap<>();
  private Logger root;

  @Override
  public void beforeEach(ExtensionContext context) {
    root = (Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
    appender.list.clear();
    appender.start();
    root.addAppender(appender);
    for (String name : CAPTURED_LOGGERS) {
      Logger logger = (Logger) LoggerFactory.getLogger(name);
      previousLevels.put(logger, logger.getLevel());
      logger.setLevel(Level.DEBUG);
    }
  }

  @Override
  public void afterEach(ExtensionContext context) {
    root.detachAppender(appender);
    appender.stop();
    previousLevels.forEach(Logger::setLevel);
    previousLevels.clear();
  }

  public List<ILoggingEvent> events() {
    return List.copyOf(appender.list);
  }

  /**
   * Asserts one event of {@code loggerName} whose message starts with {@code messagePrefix} was
   * logged at exactly {@code severity}, and returns it.
   */
  public ILoggingEvent assertLogged(Severity severity, String loggerName, String messagePrefix) {
    return appender.list.stream()
        .filter(event -> event.getLoggerName().equals(loggerName))
        .filter(event -> event.getFormattedMessage().startsWith(messagePrefix))
        .filter(event -> SeverityResolver.resolve(event) == severity)
        .findFirst()
        .orElseThrow(() -> new AssertionError("expected " + severity + " " + loggerName + " '"
            + messagePrefix + "…'; captured:\n" + describe()));
  }

  /** Asserts that no event of {@code loggerName} reached {@code severity} or above. */
  public void assertNothingAtOrAbove(Severity severity, String loggerName) {
    List<ILoggingEvent> found = appender.list.stream()
        .filter(event -> event.getLoggerName().equals(loggerName))
        .filter(event -> SeverityResolver.resolve(event).isAtLeast(severity))
        .toList();
    if (!found.isEmpty()) {
      throw new AssertionError("expected nothing at or above " + severity + " on " + loggerName
          + "; captured:\n" + describe());
    }
  }

  /** Asserts that no message or attached exception contains any of {@code values}. */
  public void assertNotContains(String... values) {
    for (ILoggingEvent event : appender.list) {
      String text = event.getFormattedMessage()
          + (event.getThrowableProxy() == null ? "" : ThrowableProxyUtil.asString(event.getThrowableProxy()));
      for (String value : values) {
        if (value != null && !value.isEmpty() && text.contains(value)) {
          throw new AssertionError("a log event contains a value that must not be logged: "
              + event.getLoggerName() + " " + SeverityResolver.resolve(event));
        }
      }
    }
  }

  private String describe() {
    return appender.list.stream()
        .map(e -> "  " + SeverityResolver.resolve(e) + " " + e.getLoggerName() + " " + e.getFormattedMessage())
        .collect(Collectors.joining("\n"));
  }
}
