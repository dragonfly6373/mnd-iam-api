package com.mnd.iam.domain.rbac.model;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import java.io.Serializable;
import java.util.Objects;

/** Primary key of {@code invite_rbac_role}: {@code (invite_id, rbac_role_id)}. */
@Embeddable
public class InviteRbacRoleId implements Serializable {

  @Column(name = "invite_id", nullable = false, length = 255)
  private String inviteId;

  /** A {@code store_role.id}. */
  @Column(name = "rbac_role_id", nullable = false, length = 255)
  private String rbacRoleId;

  protected InviteRbacRoleId() {}

  public InviteRbacRoleId(String inviteId, String rbacRoleId) {
    this.inviteId = inviteId;
    this.rbacRoleId = rbacRoleId;
  }

  public String getInviteId() {
    return inviteId;
  }

  public String getRbacRoleId() {
    return rbacRoleId;
  }

  @Override
  public boolean equals(Object other) {
    return this == other || other instanceof InviteRbacRoleId that
        && Objects.equals(inviteId, that.inviteId) && Objects.equals(rbacRoleId, that.rbacRoleId);
  }

  @Override
  public int hashCode() {
    return Objects.hash(inviteId, rbacRoleId);
  }
}
