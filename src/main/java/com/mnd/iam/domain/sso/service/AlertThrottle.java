package com.mnd.iam.domain.sso.service;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.OptionalLong;

/**
 * Lets one {@code ALERT} line per key through per interval and counts the rest (E03-T02 OD4-A), so
 * a blocked token endpoint under load does not flood the log.
 */
final class AlertThrottle {

  private record Entry(Instant lastLogged, long suppressed) {}

  private final Duration interval;
  private final Map<String, Entry> entries = new HashMap<>();

  AlertThrottle(Duration interval) {
    this.interval = interval;
  }

  /**
   * Whether to log now; if so, the number of lines suppressed since the last one.
   */
  synchronized OptionalLong admit(String key, Instant now) {
    Entry entry = entries.get(key);
    if (entry == null || !now.isBefore(entry.lastLogged().plus(interval))) {
      entries.put(key, new Entry(now, 0));
      return OptionalLong.of(entry == null ? 0 : entry.suppressed());
    }
    entries.put(key, new Entry(entry.lastLogged(), entry.suppressed() + 1));
    return OptionalLong.empty();
  }

  /** Forgets every key, so the next problem is logged at once (after a recovery). */
  synchronized void reset() {
    entries.clear();
  }
}
