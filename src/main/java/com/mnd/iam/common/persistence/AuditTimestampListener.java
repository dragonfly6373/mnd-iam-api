package com.mnd.iam.common.persistence;

import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;

/** Sets {@code created_at} once and {@code updated_at} on every write, in UTC (same as store-api). */
public class AuditTimestampListener {

  @PrePersist
  public void prePersist(Object entity) {
    if (entity instanceof Auditable auditable) {
      OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
      if (auditable.getCreatedAt() == null) {
        auditable.setCreatedAt(now);
      }
      auditable.setUpdatedAt(now);
    }
  }

  @PreUpdate
  public void preUpdate(Object entity) {
    if (entity instanceof Auditable auditable) {
      auditable.setUpdatedAt(OffsetDateTime.now(ZoneOffset.UTC));
    }
  }
}
