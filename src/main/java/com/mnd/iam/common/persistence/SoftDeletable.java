package com.mnd.iam.common.persistence;

import java.time.OffsetDateTime;

/** An entity soft-deleted through {@code deleted_at}; active reads must filter it. */
public interface SoftDeletable {

  OffsetDateTime getDeletedAt();

  void setDeletedAt(OffsetDateTime deletedAt);

  default boolean isDeleted() {
    return getDeletedAt() != null;
  }
}
