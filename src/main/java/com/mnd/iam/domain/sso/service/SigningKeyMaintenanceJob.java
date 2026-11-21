package com.mnd.iam.domain.sso.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;

/**
 * Runs signing-key maintenance in every instance (E03-T02 OD3-A); the {@code FOR UPDATE SKIP
 * LOCKED} claim inside lets one instance act per run. A failed run is contained and retried on the
 * next one.
 */
public class SigningKeyMaintenanceJob {

  private static final Logger log = LoggerFactory.getLogger(SigningKeyMaintenanceJob.class);

  private final SigningKeyService keys;

  public SigningKeyMaintenanceJob(SigningKeyService keys) {
    this.keys = keys;
  }

  @Scheduled(fixedDelayString = "${iam.sso.signing-keys.maintenance-delay:PT5M}",
      initialDelayString = "${iam.sso.signing-keys.maintenance-delay:PT5M}")
  public void run() {
    try {
      keys.runMaintenance();
    } catch (RuntimeException e) {
      // Contained: the current keys keep working; the next run tries again.
      log.error("sso.signing_keys.maintenance.failed reason={} effect=retryNextRun", e.getClass().getSimpleName());
    }
  }
}
