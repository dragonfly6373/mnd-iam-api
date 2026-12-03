package com.mnd.iam.common.ratelimit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;

/** Deletes counter windows that can no longer matter (E06-T03). Any instance may run it; a delete is idempotent. */
public class RateLimitSweepJob {

  private static final Logger log = LoggerFactory.getLogger(RateLimitSweepJob.class);
  /** Longer than any configured window is expected to be; a counter older than this is dead weight. */
  static final long RETENTION_SECONDS = 24 * 3600L;

  private final RateLimiter limiter;

  public RateLimitSweepJob(RateLimiter limiter) {
    this.limiter = limiter;
  }

  @Scheduled(fixedDelayString = "${iam.rate-limit.sweep-delay:PT10M}", initialDelayString = "${iam.rate-limit.sweep-delay:PT10M}")
  public int sweep() {
    int removed = limiter.purge(RETENTION_SECONDS);
    log.debug("ratelimit.swept removed={}", removed);
    return removed;
  }
}
