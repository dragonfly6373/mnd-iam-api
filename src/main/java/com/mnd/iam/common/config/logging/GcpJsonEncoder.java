package com.mnd.iam.common.config.logging;

import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.IThrowableProxy;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import ch.qos.logback.core.encoder.EncoderBase;
import com.mnd.iam.common.logging.AuditLoggers;
import java.nio.charset.StandardCharsets;
import java.time.format.DateTimeFormatter;

/**
 * Cloud Logging structured-stdout encoder (ADR-001 D11), field-compatible with mnd-store-api: one
 * JSON object per line with {@code time} (RFC 3339, UTC), {@code severity} (resolved by
 * {@link SeverityResolver}), {@code message}, {@code logger}, {@code thread}, and
 * {@code logging.googleapis.com/labels} {@code {"stream":"audit"}} on audit loggers. An attached
 * exception is appended to {@code message} in the standard Java format so Error Reporting detects
 * it; {@code message} is capped at {@value #MAX_MESSAGE_CHARS} characters.
 */
public class GcpJsonEncoder extends EncoderBase<ILoggingEvent> {

  static final String LABELS = "logging.googleapis.com/labels";
  static final int MAX_MESSAGE_CHARS = 64 * 1024;
  static final String TRUNCATED = "…[truncated]";

  private static final byte[] NO_BYTES = new byte[0];

  @Override
  public byte[] headerBytes() {
    return NO_BYTES;
  }

  @Override
  public byte[] footerBytes() {
    return NO_BYTES;
  }

  @Override
  public byte[] encode(ILoggingEvent event) {
    StringBuilder json = new StringBuilder(256).append('{');
    field(json, "time", DateTimeFormatter.ISO_INSTANT.format(event.getInstant())).append(',');
    field(json, "severity", SeverityResolver.resolve(event).name()).append(',');
    field(json, "message", message(event)).append(',');
    field(json, "logger", event.getLoggerName()).append(',');
    field(json, "thread", event.getThreadName());
    if (AuditLoggers.isAudit(event.getLoggerName())) {
      json.append(',');
      string(json, LABELS).append(":{");
      field(json, "stream", "audit").append('}');
    }
    return json.append("}\n").toString().getBytes(StandardCharsets.UTF_8);
  }

  static String message(ILoggingEvent event) {
    String message = event.getFormattedMessage();
    if (message == null) {
      message = "";
    }
    IThrowableProxy throwable = event.getThrowableProxy();
    if (throwable != null) {
      message = message + "\n" + ThrowableProxyUtil.asString(throwable);
    }
    if (message.length() > MAX_MESSAGE_CHARS) {
      int cut = MAX_MESSAGE_CHARS - TRUNCATED.length();
      if (Character.isHighSurrogate(message.charAt(cut - 1))) {
        cut--; // never split a surrogate pair
      }
      message = message.substring(0, cut) + TRUNCATED;
    }
    return message;
  }

  private static StringBuilder field(StringBuilder json, String name, String value) {
    string(json, name).append(':');
    return value == null ? json.append("null") : string(json, value);
  }

  /** Appends {@code value} as a JSON string literal (RFC 8259 escaping). */
  static StringBuilder string(StringBuilder json, String value) {
    json.append('"');
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      switch (c) {
        case '"' -> json.append("\\\"");
        case '\\' -> json.append("\\\\");
        case '\n' -> json.append("\\n");
        case '\r' -> json.append("\\r");
        case '\t' -> json.append("\\t");
        case '\b' -> json.append("\\b");
        case '\f' -> json.append("\\f");
        default -> {
          if (c < 0x20 || c == ' ' || c == ' ') {
            json.append(String.format("\\u%04x", (int) c));
          } else {
            json.append(c);
          }
        }
      }
    }
    return json.append('"');
  }
}
