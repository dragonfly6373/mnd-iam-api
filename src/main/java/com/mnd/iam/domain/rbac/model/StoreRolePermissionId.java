package com.mnd.iam.domain.rbac.model;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import java.io.Serializable;
import java.util.Objects;

/** Primary key of {@code store_role_permission}: {@code (store_role_id, permission)}. */
@Embeddable
public class StoreRolePermissionId implements Serializable {

  @Column(name = "store_role_id", nullable = false, columnDefinition = "text")
  private String storeRoleId;

  @Column(nullable = false, columnDefinition = "text")
  private String permission;

  protected StoreRolePermissionId() {}

  public StoreRolePermissionId(String storeRoleId, String permission) {
    this.storeRoleId = storeRoleId;
    this.permission = permission;
  }

  public String getStoreRoleId() {
    return storeRoleId;
  }

  public String getPermission() {
    return permission;
  }

  @Override
  public boolean equals(Object other) {
    return this == other || other instanceof StoreRolePermissionId that
        && Objects.equals(storeRoleId, that.storeRoleId) && Objects.equals(permission, that.permission);
  }

  @Override
  public int hashCode() {
    return Objects.hash(storeRoleId, permission);
  }
}
