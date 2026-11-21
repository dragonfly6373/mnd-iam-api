package com.mnd.iam.domain.rbac.dto;

import java.time.OffsetDateTime;

/**
 * The outcome of applying one pushed change: the store's status afterwards, the change time now
 * stored, and what happened.
 */
public record StoreDirectoryChange(
    String storeId, StoreStatus status, OffsetDateTime sourceChangedAt, Outcome outcome) {

  public enum Outcome {
    /** First change seen for this store. */
    REGISTERED,
    /** A newer change with a different status. */
    CHANGED,
    /** A newer change with the same status (only the change time moved). */
    UNCHANGED,
    /** Equal to or older than the stored change: ignored (replay-safe). */
    STALE
  }
}
