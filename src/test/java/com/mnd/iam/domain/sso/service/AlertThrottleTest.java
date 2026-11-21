package com.mnd.iam.domain.sso.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;

/** E03-T02 OD4-A: one ALERT per reason and interval, with the count of suppressed ones. */
class AlertThrottleTest {

  private static final Instant T0 = Instant.parse("2026-11-21T00:00:00Z");

  @Test
  void letsOneLineThroughPerIntervalAndCountsTheRest() {
    AlertThrottle throttle = new AlertThrottle(Duration.ofMinutes(1));
    assertThat(throttle.admit("a", T0)).hasValue(0);
    assertThat(throttle.admit("a", T0.plusSeconds(10))).isEmpty();
    assertThat(throttle.admit("a", T0.plusSeconds(59))).isEmpty();
    assertThat(throttle.admit("b", T0.plusSeconds(59))).hasValue(0);
    assertThat(throttle.admit("a", T0.plusSeconds(60))).hasValue(2);
    assertThat(throttle.admit("a", T0.plusSeconds(61))).isEmpty();
    throttle.reset();
    assertThat(throttle.admit("a", T0.plusSeconds(62))).hasValue(0);
  }
}
