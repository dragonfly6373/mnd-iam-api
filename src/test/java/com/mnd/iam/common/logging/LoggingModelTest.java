package com.mnd.iam.common.logging;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.slf4j.MarkerFactory;

class LoggingModelTest {

  @Test
  void severityParsesNamesIgnoringCaseAndRejectsUnknownOnes() {
    assertThat(Severity.parse(" notice ")).isEqualTo(Severity.NOTICE);
    assertThatThrownBy(() -> Severity.parse("FATAL"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("allowed: DEFAULT, DEBUG, INFO, NOTICE");
    assertThat(Severity.ALERT.value()).isEqualTo(700);
  }

  @Test
  void markersCarryTheirSeverityAlsoWhenReferenced() {
    var composite = MarkerFactory.getDetachedMarker("custom");
    composite.add(SeverityMarkers.CRITICAL);
    assertThat(SeverityMarkers.severityOf(SeverityMarkers.NOTICE)).isEqualTo(Severity.NOTICE);
    assertThat(SeverityMarkers.severityOf(composite)).isEqualTo(Severity.CRITICAL);
    assertThat(SeverityMarkers.severityOf(MarkerFactory.getMarker("other"))).isNull();
  }

  @Test
  void maskingKeepsOnlyWhatIsSafe() {
    assertThat(LogMasking.email("alice@example.vn")).isEqualTo("a***@example.vn");
    assertThat(LogMasking.email("no-at-sign")).isEqualTo("***");
    assertThat(LogMasking.phone("+84 901 234 567")).isEqualTo("***567");
    assertThat(LogMasking.phone("12")).isEqualTo("***");
    assertThat(LogMasking.secret("sk_abc_secret")).isEqualTo("***");
  }

  @Test
  void logSafeIdsCannotForgeLinesAndAreCapped() {
    assertThat(LogSafe.id("google\nINFO forged")).isEqualTo("google_INFO forged");
    assertThat(LogSafe.id("a\r\tb\u2028c")).isEqualTo("a__b_c");
    assertThat(LogSafe.id("x".repeat(100))).hasSize(65).endsWith("…");
    assertThat(LogSafe.id(null)).isNull();
  }

  @Test
  void auditLoggersAreNamedByDomainAndTopic() {
    assertThat(AuditLoggers.get("rbac", "role").getName()).isEqualTo("audit.rbac.role");
    assertThat(AuditLoggers.isAudit("audit.sso.key")).isTrue();
    assertThat(AuditLoggers.isAudit("auditor")).isFalse();
    assertThatThrownBy(() -> AuditLoggers.get("RBAC", "role")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> AuditLoggers.get("rbac", "a.b")).isInstanceOf(IllegalArgumentException.class);
  }
}
