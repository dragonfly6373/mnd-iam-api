package com.mnd.iam.common.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.MappedSuperclass;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;

/** Base of entities with {@code created_at}, {@code updated_at}, and {@code deleted_at}. */
@MappedSuperclass
@EntityListeners(AuditTimestampListener.class)
public abstract class AuditedSoftDeleteEntity implements Auditable, SoftDeletable {

  @Column(name = "created_at", nullable = false)
  private OffsetDateTime createdAt;

  @Column(name = "updated_at", nullable = false)
  private OffsetDateTime updatedAt;

  @Column(name = "deleted_at")
  private OffsetDateTime deletedAt;

  @Override
  public OffsetDateTime getCreatedAt() {
    return createdAt;
  }

  @Override
  public void setCreatedAt(OffsetDateTime createdAt) {
    this.createdAt = createdAt;
  }

  @Override
  public OffsetDateTime getUpdatedAt() {
    return updatedAt;
  }

  @Override
  public void setUpdatedAt(OffsetDateTime updatedAt) {
    this.updatedAt = updatedAt;
  }

  @Override
  public OffsetDateTime getDeletedAt() {
    return deletedAt;
  }

  @Override
  public void setDeletedAt(OffsetDateTime deletedAt) {
    this.deletedAt = deletedAt;
  }

  /** Soft-deletes now (UTC), keeping an earlier deletion time if already deleted. */
  public void softDelete() {
    if (deletedAt == null) {
      deletedAt = OffsetDateTime.now(ZoneOffset.UTC);
    }
  }
}
