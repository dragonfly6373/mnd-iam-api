package com.mnd.iam.domain.rbac.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;

/** One append-only row of the platform-role change history (table {@code platform_role_audit}, {@code V017}). */
@Entity
@Table(name = "platform_role_audit")
public class PlatformRoleAuditEntry {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(name = "at", nullable = false, updatable = false)
  private OffsetDateTime at;

  @Column(nullable = false, updatable = false, columnDefinition = "text")
  private String action;

  @Column(name = "platform_role_id", nullable = false, updatable = false, columnDefinition = "text")
  private String platformRoleId;

  @Column(name = "role_code", nullable = false, updatable = false, columnDefinition = "text")
  private String roleCode;

  @Column(name = "user_id", updatable = false, columnDefinition = "text")
  private String userId;

  @Column(updatable = false, columnDefinition = "text")
  private String permission;

  @Column(name = "actor_user_id", nullable = false, updatable = false, columnDefinition = "text")
  private String actorUserId;

  protected PlatformRoleAuditEntry() {}

  public PlatformRoleAuditEntry(String id, String action, String platformRoleId, String roleCode, String userId,
      String permission, String actorUserId) {
    this.id = id;
    this.at = OffsetDateTime.now(ZoneOffset.UTC);
    this.action = action;
    this.platformRoleId = platformRoleId;
    this.roleCode = roleCode;
    this.userId = userId;
    this.permission = permission;
    this.actorUserId = actorUserId;
  }

  public String getId() {
    return id;
  }

  public OffsetDateTime getAt() {
    return at;
  }

  public String getAction() {
    return action;
  }

  public String getPlatformRoleId() {
    return platformRoleId;
  }

  public String getRoleCode() {
    return roleCode;
  }

  public String getUserId() {
    return userId;
  }

  public String getPermission() {
    return permission;
  }

  public String getActorUserId() {
    return actorUserId;
  }
}
