package com.mnd.iam.domain.rbac.model;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import java.io.Serializable;
import java.util.Objects;

/** Primary key of {@code platform_role_permission}: {@code (platform_role_id, permission)}. */
@Embeddable
public class PlatformRolePermissionId implements Serializable {

  @Column(name = "platform_role_id", nullable = false, columnDefinition = "text")
  private String platformRoleId;

  @Column(name = "permission", nullable = false, columnDefinition = "text")
  private String permission;

  protected PlatformRolePermissionId() {}

  public PlatformRolePermissionId(String platformRoleId, String permission) {
    this.platformRoleId = platformRoleId;
    this.permission = permission;
  }

  public String getPlatformRoleId() {
    return platformRoleId;
  }

  public String getPermission() {
    return permission;
  }

  @Override
  public boolean equals(Object other) {
    return this == other || other instanceof PlatformRolePermissionId that
        && Objects.equals(platformRoleId, that.platformRoleId) && Objects.equals(permission, that.permission);
  }

  @Override
  public int hashCode() {
    return Objects.hash(platformRoleId, permission);
  }
}
