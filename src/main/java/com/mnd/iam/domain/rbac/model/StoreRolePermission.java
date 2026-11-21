package com.mnd.iam.domain.rbac.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

/**
 * One permission code granted by a store role. Removal is a soft delete of this row; re-adding the
 * code restores it.
 */
@Entity
@Table(name = "store_role_permission")
public class StoreRolePermission extends AuditedSoftDeleteEntity {

  @EmbeddedId
  private StoreRolePermissionId id;

  protected StoreRolePermission() {}

  public StoreRolePermission(String storeRoleId, String permission) {
    this.id = new StoreRolePermissionId(storeRoleId, permission);
  }

  public StoreRolePermissionId getId() {
    return id;
  }
}
