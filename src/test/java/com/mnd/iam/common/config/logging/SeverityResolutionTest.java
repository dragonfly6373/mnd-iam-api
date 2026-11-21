package com.mnd.iam.common.config.logging;

import static com.mnd.iam.common.config.logging.LogEvents.event;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ch.qos.logback.classic.Level;
import ch.qos.logback.core.spi.FilterReply;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.common.logging.SeverityMarkers;
import org.junit.jupiter.api.Test;

class SeverityResolutionTest {

  private static final String APP = "com.mnd.iam.x";

  @Test
  void baseLevelsMapToTheNineSeverities() {
    assertThat(SeverityResolver.resolve(event(APP, Level.TRACE, null))).isEqualTo(Severity.DEBUG);
    assertThat(SeverityResolver.resolve(event(APP, Level.DEBUG, null))).isEqualTo(Severity.DEBUG);
    assertThat(SeverityResolver.resolve(event(APP, Level.INFO, null))).isEqualTo(Severity.INFO);
    assertThat(SeverityResolver.resolve(event(APP, Level.WARN, null))).isEqualTo(Severity.WARNING);
    assertThat(SeverityResolver.resolve(event(APP, Level.ERROR, null))).isEqualTo(Severity.ERROR);
  }

  @Test
  void markersRaiseTheSeverityOnTheirBaseLevel() {
    assertThat(SeverityResolver.resolve(event(APP, Level.INFO, SeverityMarkers.NOTICE))).isEqualTo(Severity.NOTICE);
    assertThat(SeverityResolver.resolve(event(APP, Level.ERROR, SeverityMarkers.CRITICAL))).isEqualTo(Severity.CRITICAL);
    assertThat(SeverityResolver.resolve(event(APP, Level.ERROR, SeverityMarkers.ALERT))).isEqualTo(Severity.ALERT);
    assertThat(SeverityResolver.resolve(event(APP, Level.ERROR, SeverityMarkers.EMERGENCY))).isEqualTo(Severity.EMERGENCY);
  }

  @Test
  void theHigherOfMarkerAndLevelWins() {
    assertThat(SeverityResolver.resolve(event(APP, Level.ERROR, SeverityMarkers.NOTICE))).isEqualTo(Severity.ERROR);
    assertThat(SeverityResolver.resolve(event(APP, Level.INFO, SeverityMarkers.ALERT))).isEqualTo(Severity.ALERT);
  }

  @Test
  void defaultMarkerLowersOnlyInfoAndBelow() {
    assertThat(SeverityResolver.resolve(event(APP, Level.INFO, SeverityMarkers.DEFAULT))).isEqualTo(Severity.DEFAULT);
    assertThat(SeverityResolver.resolve(event(APP, Level.WARN, SeverityMarkers.DEFAULT))).isEqualTo(Severity.WARNING);
  }

  @Test
  void auditInfoWithoutMarkerIsNotice() {
    assertThat(SeverityResolver.resolve(event("audit.rbac.role", Level.INFO, null))).isEqualTo(Severity.NOTICE);
    assertThat(SeverityResolver.resolve(event("audit.rbac.role", Level.DEBUG, null))).isEqualTo(Severity.DEBUG);
    assertThat(SeverityResolver.resolve(event("audit.rbac.role", Level.WARN, null))).isEqualTo(Severity.WARNING);
  }

  @Test
  void productionFilterKeepsNoticeAndAboveOnly() {
    MinSeverityFilter filter = new MinSeverityFilter();
    filter.setMinSeverity("NOTICE");
    assertThat(filter.decide(event(APP, Level.INFO, null))).isEqualTo(FilterReply.DENY);
    assertThat(filter.decide(event(APP, Level.INFO, SeverityMarkers.DEFAULT))).isEqualTo(FilterReply.DENY);
    assertThat(filter.decide(event(APP, Level.INFO, SeverityMarkers.NOTICE))).isEqualTo(FilterReply.NEUTRAL);
    assertThat(filter.decide(event("audit.sso.key", Level.INFO, null))).isEqualTo(FilterReply.NEUTRAL);
    assertThat(filter.decide(event(APP, Level.WARN, null))).isEqualTo(FilterReply.NEUTRAL);
  }

  @Test
  void filterRejectsAnUnknownSeverityName() {
    assertThatThrownBy(() -> new MinSeverityFilter().setMinSeverity("VERBOSE"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void textConverterPrintsTheResolvedSeverity() {
    assertThat(new SeverityConverter().convert(event(APP, Level.INFO, SeverityMarkers.NOTICE))).isEqualTo("NOTICE");
  }
}
