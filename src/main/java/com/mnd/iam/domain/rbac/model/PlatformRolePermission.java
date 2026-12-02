package com.mnd.iam.domain.rbac.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

/** One permission of a platform role; the code is a {@code PlatformPermission}. */
@Entity
@Table(name = "platform_role_permission")
public class PlatformRolePermission extends AuditedSoftDeleteEntity {

  @EmbeddedId
  private PlatformRolePermissionId id;

  protected PlatformRolePermission() {}

  public PlatformRolePermission(String platformRoleId, String permission) {
    this.id = new PlatformRolePermissionId(platformRoleId, permission);
  }

  public PlatformRolePermissionId getId() {
    return id;
  }
}
