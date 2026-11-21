package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.rbac.dto.StoreDirectoryChange;
import com.mnd.iam.domain.rbac.dto.StoreDirectoryChange.Outcome;
import com.mnd.iam.domain.rbac.dto.StoreStatus;
import com.mnd.iam.domain.rbac.repository.StoreDirectoryRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** {@link StoreDirectory} and {@link StoreDirectoryContract} over {@code store_directory} (ADR-003). */
@Service
class StoreDirectoryService implements StoreDirectory, StoreDirectoryContract {

  private static final Logger log = LoggerFactory.getLogger(StoreDirectoryService.class);
  private static final Logger audit = AuditLoggers.get("rbac", "store_directory");

  static final int MAX_STORE_ID_LENGTH = 255;
  static final Duration MAX_CLOCK_SKEW = Duration.ofMinutes(5);

  private final StoreDirectoryRepository directory;
  private final Clock clock;

  StoreDirectoryService(StoreDirectoryRepository directory) {
    this.directory = directory;
    this.clock = Clock.systemUTC();
  }

  @Override
  @Transactional(readOnly = true)
  public boolean isActiveStore(String storeId) {
    boolean active = storeId != null && !storeId.isBlank()
        && directory.findStatus(storeId).map(StoreStatus.ACTIVE.code()::equals).orElse(false);
    // The caller decides what an inactive store means and logs it (as in store-api).
    log.debug("rbac.storeDirectory.checked store={} active={}", LogSafe.id(storeId), active);
    return active;
  }

  @Override
  @Transactional
  public StoreDirectoryChange applyChange(String storeId, StoreStatus status, OffsetDateTime changedAt) {
    log.debug("rbac.storeDirectory.change.start store={} status={}", LogSafe.id(storeId),
        status == null ? null : status.code());
    if (storeId == null || storeId.isBlank() || storeId.length() > MAX_STORE_ID_LENGTH) {
      reject("invalidStoreId", "storeId: must be 1 to " + MAX_STORE_ID_LENGTH + " characters");
    }
    if (status == null) {
      reject("missingStatus", "status: must be active or deactivated");
    }
    if (changedAt == null) {
      reject("missingChangedAt", "changedAt: is required");
    }
    if (changedAt.isAfter(OffsetDateTime.now(clock).plus(MAX_CLOCK_SKEW))) {
      reject("changedAtInFuture", "changedAt: must not be in the future");
    }

    var applied = directory.upsertIfNewer(storeId, status.code(), changedAt);
    if (applied.isEmpty()) {
      StoreDirectoryRepository.Row current = directory.find(storeId).orElseThrow();
      log.info("rbac.storeDirectory.change.stale store={} status={} storedStatus={}",
          LogSafe.id(storeId), status.code(), current.status());
      return new StoreDirectoryChange(storeId, StoreStatus.fromCode(current.status()).orElseThrow(),
          current.sourceChangedAt(), Outcome.STALE);
    }

    StoreDirectoryRepository.UpsertResult row = applied.get();
    Outcome outcome = row.inserted() ? Outcome.REGISTERED
        : status.code().equals(row.previousStatus()) ? Outcome.UNCHANGED : Outcome.CHANGED;
    if (outcome == Outcome.UNCHANGED) {
      log.info("rbac.storeDirectory.change.unchanged store={} status={}", LogSafe.id(storeId), status.code());
    } else {
      audit.info("rbac.storeDirectory.{} store={} status={} previousStatus={}",
          outcome == Outcome.REGISTERED ? "registered" : "changed",
          LogSafe.id(storeId), status.code(), row.previousStatus());
    }
    return new StoreDirectoryChange(storeId, status, row.sourceChangedAt(), outcome);
  }

  private static void reject(String reason, String message) {
    log.info("rbac.storeDirectory.change.rejected reason={}", reason);
    throw new BadRequestException(message);
  }
}
