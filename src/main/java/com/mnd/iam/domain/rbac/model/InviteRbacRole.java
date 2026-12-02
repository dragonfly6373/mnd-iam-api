package com.mnd.iam.domain.rbac.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

/** A role an invitation will grant on acceptance (V001 {@code invite_rbac_role}, unchanged); soft-deleted when consumed. */
@Entity
@Table(name = "invite_rbac_role")
public class InviteRbacRole extends AuditedSoftDeleteEntity {

  @EmbeddedId
  private InviteRbacRoleId id;

  @Column(name = "id", nullable = false, length = 255)
  private String rowId;

  protected InviteRbacRole() {}

  public InviteRbacRole(String inviteId, String roleId, String rowId) {
    this.id = new InviteRbacRoleId(inviteId, roleId);
    this.rowId = rowId;
  }

  public InviteRbacRoleId getId() {
    return id;
  }
}
