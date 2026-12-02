package com.mnd.iam.domain.rbac.model;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import java.io.Serializable;
import java.util.Objects;

/** Primary key of {@code platform_role_assignment}: {@code (user_id, platform_role_id)}. */
@Embeddable
public class PlatformRoleAssignmentId implements Serializable {

  @Column(name = "user_id", nullable = false, columnDefinition = "text")
  private String userId;

  @Column(name = "platform_role_id", nullable = false, columnDefinition = "text")
  private String platformRoleId;

  protected PlatformRoleAssignmentId() {}

  public PlatformRoleAssignmentId(String userId, String platformRoleId) {
    this.userId = userId;
    this.platformRoleId = platformRoleId;
  }

  public String getUserId() {
    return userId;
  }

  public String getPlatformRoleId() {
    return platformRoleId;
  }

  @Override
  public boolean equals(Object other) {
    return this == other || other instanceof PlatformRoleAssignmentId that
        && Objects.equals(userId, that.userId) && Objects.equals(platformRoleId, that.platformRoleId);
  }

  @Override
  public int hashCode() {
    return Objects.hash(userId, platformRoleId);
  }
}
