package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.domain.rbac.model.PlatformRoleAuditEntry;
import com.mnd.iam.domain.rbac.repository.PlatformRoleAuditRepository;
import java.util.UUID;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writes the change history behind {@code GET /system/iam/platform-roles/audit}. It joins the caller's transaction
 * ({@code MANDATORY}), so a change that rolls back (for example the last-manager guard) leaves no history row.
 */
@Component
class PlatformRoleAuditRecorder {

  static final String GRANTED = "granted";
  static final String REVOKED = "revoked";
  static final String PERMISSION_ADDED = "permissionAdded";
  static final String PERMISSION_REMOVED = "permissionRemoved";

  private final PlatformRoleAuditRepository entries;

  PlatformRoleAuditRecorder(PlatformRoleAuditRepository entries) {
    this.entries = entries;
  }

  @Transactional(propagation = Propagation.MANDATORY)
  void assignment(String action, String roleId, String roleCode, String userId, String actorId) {
    entries.save(new PlatformRoleAuditEntry(UUID.randomUUID().toString(), action, roleId, roleCode, userId, null, actorId));
  }

  @Transactional(propagation = Propagation.MANDATORY)
  void permission(String action, String roleId, String roleCode, String permission, String actorId) {
    entries.save(new PlatformRoleAuditEntry(UUID.randomUUID().toString(), action, roleId, roleCode, null, permission, actorId));
  }
}
