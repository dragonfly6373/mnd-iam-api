package com.mnd.iam.common.persistence;

import java.time.OffsetDateTime;

/** An entity with {@code created_at} and {@code updated_at} maintained by {@link AuditTimestampListener}. */
public interface Auditable {

  OffsetDateTime getCreatedAt();

  void setCreatedAt(OffsetDateTime createdAt);

  OffsetDateTime getUpdatedAt();

  void setUpdatedAt(OffsetDateTime updatedAt);
}
