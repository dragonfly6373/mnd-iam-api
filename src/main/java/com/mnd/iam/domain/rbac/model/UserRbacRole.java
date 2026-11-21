package com.mnd.iam.domain.rbac.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

/**
 * An assignment of a store role to a user (V001 {@code user_rbac_role}, unchanged). Revocation is a
 * soft delete; a re-grant restores the row. The {@code id} column is not the key, as in the source.
 */
@Entity
@Table(name = "user_rbac_role")
public class UserRbacRole extends AuditedSoftDeleteEntity {

  @EmbeddedId
  private UserRbacRoleId id;

  @Column(name = "id", nullable = false, length = 255)
  private String rowId;

  protected UserRbacRole() {}

  public UserRbacRole(String userId, String roleId, String rowId) {
    this.id = new UserRbacRoleId(userId, roleId);
    this.rowId = rowId;
  }

  public UserRbacRoleId getId() {
    return id;
  }

  public String getRowId() {
    return rowId;
  }
}
