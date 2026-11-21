package com.mnd.iam.common.config.logging;

import static com.mnd.iam.common.config.logging.LogEvents.event;
import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import com.jayway.jsonpath.JsonPath;
import com.jayway.jsonpath.PathNotFoundException;
import com.mnd.iam.common.logging.SeverityMarkers;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class GcpJsonEncoderTest {

  private final GcpJsonEncoder encoder = new GcpJsonEncoder();

  private String encode(ch.qos.logback.classic.spi.ILoggingEvent event) {
    String line = new String(encoder.encode(event), StandardCharsets.UTF_8);
    assertThat(line).endsWith("}\n").doesNotContain("\n{");
    return line;
  }

  @Test
  void writesOneJsonObjectWithTheGcpFields() {
    String line = encode(event("com.mnd.iam.x", Level.INFO, SeverityMarkers.NOTICE,
        "rbac.role.granted \"quoted\"\ttab \u0001", null));
    assertThat((String) JsonPath.read(line, "$.severity")).isEqualTo("NOTICE");
    assertThat((String) JsonPath.read(line, "$.message")).isEqualTo("rbac.role.granted \"quoted\"\ttab \u0001");
    assertThat((String) JsonPath.read(line, "$.logger")).isEqualTo("com.mnd.iam.x");
    assertThat((String) JsonPath.read(line, "$.thread")).isEqualTo("test-thread");
    assertThat((String) JsonPath.read(line, "$.time")).endsWith("Z");
    try {
      JsonPath.read(line, "$['logging.googleapis.com/labels']");
      throw new AssertionError("non-audit events carry no labels");
    } catch (PathNotFoundException expected) {
      // no labels
    }
  }

  @Test
  void labelsAuditEventsForTheAuditSink() {
    String line = encode(event("audit.sso.key", Level.INFO, null));
    assertThat((String) JsonPath.read(line, "$.severity")).isEqualTo("NOTICE");
    assertThat((String) JsonPath.read(line, "$['logging.googleapis.com/labels'].stream")).isEqualTo("audit");
  }

  @Test
  void appendsTheExceptionAndCapsTheMessage() {
    String line = encode(event("com.mnd.iam.x", Level.ERROR, null, "boom", new IllegalStateException("cause")));
    assertThat((String) JsonPath.read(line, "$.message")).startsWith("boom\njava.lang.IllegalStateException: cause");

    String huge = "x".repeat(GcpJsonEncoder.MAX_MESSAGE_CHARS + 10);
    String message = JsonPath.read(encode(event("com.mnd.iam.x", Level.INFO, null, huge, null)), "$.message");
    assertThat(message).hasSize(GcpJsonEncoder.MAX_MESSAGE_CHARS).endsWith(GcpJsonEncoder.TRUNCATED);
  }
}
