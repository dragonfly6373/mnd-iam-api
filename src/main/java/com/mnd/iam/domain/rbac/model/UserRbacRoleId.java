package com.mnd.iam.domain.rbac.model;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import java.io.Serializable;
import java.util.Objects;

/** Primary key of {@code user_rbac_role}: {@code (user_id, rbac_role_id)}. */
@Embeddable
public class UserRbacRoleId implements Serializable {

  /** The auth identity id ({@code user.id = auth_identity.id}). */
  @Column(name = "user_id", nullable = false, length = 255)
  private String userId;

  /** A {@code store_role.id}; the store is derived from the role (store-api ADR-028 §3.3). */
  @Column(name = "rbac_role_id", nullable = false, length = 255)
  private String rbacRoleId;

  protected UserRbacRoleId() {}

  public UserRbacRoleId(String userId, String rbacRoleId) {
    this.userId = userId;
    this.rbacRoleId = rbacRoleId;
  }

  public String getUserId() {
    return userId;
  }

  public String getRbacRoleId() {
    return rbacRoleId;
  }

  @Override
  public boolean equals(Object other) {
    return this == other || other instanceof UserRbacRoleId that
        && Objects.equals(userId, that.userId) && Objects.equals(rbacRoleId, that.rbacRoleId);
  }

  @Override
  public int hashCode() {
    return Objects.hash(userId, rbacRoleId);
  }
}
