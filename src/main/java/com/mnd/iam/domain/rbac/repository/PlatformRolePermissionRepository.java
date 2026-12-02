package com.mnd.iam.domain.rbac.repository;

import com.mnd.iam.domain.rbac.model.PlatformRolePermission;
import com.mnd.iam.domain.rbac.model.PlatformRolePermissionId;
import java.util.Collection;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

/** Permissions of platform roles (table {@code platform_role_permission}). */
public interface PlatformRolePermissionRepository extends JpaRepository<PlatformRolePermission, PlatformRolePermissionId> {

  List<PlatformRolePermission> findAllById_PlatformRoleIdAndDeletedAtIsNull(String platformRoleId);

  List<PlatformRolePermission> findAllById_PlatformRoleIdInAndDeletedAtIsNull(Collection<String> platformRoleIds);

  /** Active rows whose code is not in the given catalog (startup validation). */
  List<PlatformRolePermission> findAllByDeletedAtIsNullAndId_PermissionNotIn(Collection<String> catalogCodes);
}
