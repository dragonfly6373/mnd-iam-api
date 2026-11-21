package com.mnd.iam.domain.rbac.repository;

import com.mnd.iam.domain.rbac.model.StoreRolePermission;
import com.mnd.iam.domain.rbac.model.StoreRolePermissionId;
import java.util.Collection;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface StoreRolePermissionRepository extends JpaRepository<StoreRolePermission, StoreRolePermissionId> {

  List<StoreRolePermission> findAllById_StoreRoleIdAndDeletedAtIsNull(String storeRoleId);

  List<StoreRolePermission> findAllById_StoreRoleIdInAndDeletedAtIsNull(Collection<String> storeRoleIds);

  /** Active rows whose code is not in the given catalog (startup validation). */
  List<StoreRolePermission> findAllByDeletedAtIsNullAndId_PermissionNotIn(Collection<String> catalogCodes);
}
