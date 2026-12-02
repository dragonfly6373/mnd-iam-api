package com.mnd.iam.domain.rbac.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

/** A platform role held by a staff identity. A revoke soft-deletes the row and a later grant restores it. */
@Entity
@Table(name = "platform_role_assignment")
public class PlatformRoleAssignment extends AuditedSoftDeleteEntity {

  @EmbeddedId
  private PlatformRoleAssignmentId id;

  /** {@code identity:<id>} of the granting actor, or {@code bootstrap}. */
  @Column(name = "created_by", nullable = false, columnDefinition = "text")
  private String createdBy;

  protected PlatformRoleAssignment() {}

  public PlatformRoleAssignment(String userId, String platformRoleId, String createdBy) {
    this.id = new PlatformRoleAssignmentId(userId, platformRoleId);
    this.createdBy = createdBy;
  }

  public PlatformRoleAssignmentId getId() {
    return id;
  }

  public String getCreatedBy() {
    return createdBy;
  }

  public void setCreatedBy(String createdBy) {
    this.createdBy = createdBy;
  }
}
