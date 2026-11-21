package com.mnd.iam.common.config.logging;

import ch.qos.logback.classic.encoder.PatternLayoutEncoder;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.encoder.Encoder;
import ch.qos.logback.core.encoder.EncoderBase;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * The console encoder: {@code text} (a pattern with {@code %severity}) or {@code json}
 * ({@link GcpJsonEncoder}), chosen by {@code iam.logging.format}. One appender with this encoder
 * replaces one appender per format, so Logback never reports an unused appender.
 */
public class ConsoleFormatEncoder extends EncoderBase<ILoggingEvent> {

  private String format = "text";
  private String pattern;
  private Encoder<ILoggingEvent> delegate;

  /** {@code text} or {@code json}; anything else fails Logback configuration. */
  public void setFormat(String format) {
    this.format = format == null ? "" : format.trim().toLowerCase(Locale.ROOT);
  }

  /** The pattern of the {@code text} format. */
  public void setPattern(String pattern) {
    this.pattern = pattern;
  }

  @Override
  public void start() {
    delegate = switch (format) {
      case "json" -> new GcpJsonEncoder();
      case "text" -> textEncoder();
      default -> {
        addError("iam.logging.format must be text or json, was '" + format + "'");
        yield null;
      }
    };
    if (delegate == null) {
      return;
    }
    delegate.setContext(getContext());
    delegate.start();
    super.start();
  }

  private Encoder<ILoggingEvent> textEncoder() {
    PatternLayoutEncoder text = new PatternLayoutEncoder();
    text.setPattern(pattern);
    text.setCharset(StandardCharsets.UTF_8);
    return text;
  }

  @Override
  public void stop() {
    if (delegate != null) {
      delegate.stop();
    }
    super.stop();
  }

  @Override
  public byte[] headerBytes() {
    return delegate.headerBytes();
  }

  @Override
  public byte[] encode(ILoggingEvent event) {
    return delegate.encode(event);
  }

  @Override
  public byte[] footerBytes() {
    return delegate.footerBytes();
  }
}
