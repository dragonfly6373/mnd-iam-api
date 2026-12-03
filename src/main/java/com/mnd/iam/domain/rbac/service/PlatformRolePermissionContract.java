package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.domain.rbac.dto.PlatformPermissionView;
import com.mnd.iam.domain.rbac.dto.PlatformRoleAuditPage;
import com.mnd.iam.domain.rbac.dto.PlatformRoleView;
import java.util.List;

/**
 * Permissions of platform roles, the catalog, and the change history (IAM-REQ admin TASK-032 slice c, user decision
 * 2026-12-03 (F)). The catalog and the history need {@code platform.roles.manage} or {@code platform.roles.grant}
 * held effectively; adding or removing a permission needs {@code platform.roles.manage} plus a
 * {@code PLATFORM_ROLE_CHANGE} proof bound to {@code <roleId>:<permissionCode>}.
 */
public interface PlatformRolePermissionContract {

  List<PlatformPermissionView> catalog(String actorId);

  PlatformRoleView addPermission(String actorId, String roleId, String permissionCode, String stepUpProof);

  void removePermission(String actorId, String roleId, String permissionCode, String stepUpProof);

  /** Newest first; {@code roleId} and {@code userId} are optional filters; {@code page} counts from 0. */
  PlatformRoleAuditPage audit(String actorId, String roleId, String userId, int page, int limit);
}
