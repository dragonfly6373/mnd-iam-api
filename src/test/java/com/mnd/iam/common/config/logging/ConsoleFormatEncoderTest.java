package com.mnd.iam.common.config.logging;

import static com.mnd.iam.common.config.logging.LogEvents.event;
import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.core.status.Status;
import com.mnd.iam.common.logging.SeverityMarkers;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ConsoleFormatEncoderTest {

  private static ConsoleFormatEncoder encoder(String format, LoggerContext context) {
    context.putObject(ch.qos.logback.core.CoreConstants.PATTERN_RULE_REGISTRY,
        Map.of("severity", SeverityConverter.class.getName()));
    ConsoleFormatEncoder encoder = new ConsoleFormatEncoder();
    encoder.setContext(context);
    encoder.setFormat(format);
    encoder.setPattern("%severity %logger - %msg%n");
    encoder.start();
    return encoder;
  }

  @Test
  void textFormatPrintsTheResolvedSeverity() {
    ConsoleFormatEncoder encoder = encoder("text", new LoggerContext());
    String line = new String(encoder.encode(event("com.mnd.iam.x", Level.INFO, SeverityMarkers.NOTICE)),
        StandardCharsets.UTF_8);
    assertThat(line).isEqualTo("NOTICE com.mnd.iam.x - message" + System.lineSeparator());
  }

  @Test
  void jsonFormatWritesGcpJson() {
    ConsoleFormatEncoder encoder = encoder(" JSON ", new LoggerContext());
    String line = new String(encoder.encode(event("com.mnd.iam.x", Level.WARN, null)), StandardCharsets.UTF_8);
    assertThat(line).startsWith("{\"time\":").contains("\"severity\":\"WARNING\"");
  }

  @Test
  void anUnknownFormatIsAConfigurationError() {
    LoggerContext context = new LoggerContext();
    ConsoleFormatEncoder encoder = encoder("xml", context);
    assertThat(encoder.isStarted()).isFalse();
    assertThat(context.getStatusManager().getCopyOfStatusList())
        .anyMatch(status -> status.getLevel() == Status.ERROR
            && status.getMessage().contains("must be text or json"));
  }
}
