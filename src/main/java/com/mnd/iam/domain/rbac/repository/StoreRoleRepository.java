package com.mnd.iam.domain.rbac.repository;

import com.mnd.iam.common.persistence.SoftDeleteRepository;
import com.mnd.iam.domain.rbac.model.StoreRole;
import jakarta.persistence.LockModeType;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/** Store roles; the queries are store-api's {@code StoreRoleRepository} (E02-T01). */
public interface StoreRoleRepository extends SoftDeleteRepository<StoreRole, String> {

  List<StoreRole> findAllByStoreIdAndDeletedAtIsNull(String storeId);

  List<StoreRole> findAllByIdInAndDeletedAtIsNull(java.util.Collection<String> ids);

  Optional<StoreRole> findByStoreIdAndCodeAndDeletedAtIsNull(String storeId, String code);

  /** Counts users holding the permission in the store through an active role, permission, and grant. */
  @Query("select count(distinct assignment.id.userId) "
      + "from UserRbacRole assignment, StoreRole role, StoreRolePermission permission "
      + "where assignment.id.rbacRoleId = role.id "
      + "and permission.id.storeRoleId = role.id "
      + "and role.storeId = :storeId "
      + "and permission.id.permission = :permission "
      + "and assignment.deletedAt is null "
      + "and role.deletedAt is null "
      + "and permission.deletedAt is null")
  long countActiveHolders(@Param("storeId") String storeId, @Param("permission") String permission);

  /**
   * Locks the store's active roles. Every change that can remove a {@code store.roles.manage} holder
   * takes this lock first, so last-owner checks in one store run one at a time.
   */
  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select role from StoreRole role where role.storeId = :storeId and role.deletedAt is null order by role.id")
  List<StoreRole> lockActiveByStoreId(@Param("storeId") String storeId);

  /** Permission codes the user holds in the store through active roles, permissions, and grants. */
  @Query("select distinct permission.id.permission "
      + "from UserRbacRole assignment, StoreRole role, StoreRolePermission permission "
      + "where assignment.id.userId = :userId "
      + "and assignment.id.rbacRoleId = role.id "
      + "and permission.id.storeRoleId = role.id "
      + "and role.storeId = :storeId "
      + "and assignment.deletedAt is null "
      + "and role.deletedAt is null "
      + "and permission.deletedAt is null")
  List<String> findPermissionCodesHeld(@Param("userId") String userId, @Param("storeId") String storeId);

  /**
   * Every (store, permission) pair the user holds through active roles, permissions, and grants. A
   * soft-deleted-profile identity is filtered by the caller through the identity contract.
   */
  @Query("select distinct role.storeId as storeId, permission.id.permission as permission "
      + "from UserRbacRole assignment, StoreRole role, StoreRolePermission permission "
      + "where assignment.id.userId = :userId "
      + "and assignment.id.rbacRoleId = role.id "
      + "and permission.id.storeRoleId = role.id "
      + "and assignment.deletedAt is null "
      + "and role.deletedAt is null "
      + "and permission.deletedAt is null")
  List<StorePermissionRow> findStorePermissionsHeld(@Param("userId") String userId);

  /** Projection of {@link #findStorePermissionsHeld}. */
  interface StorePermissionRow {

    String getStoreId();

    String getPermission();
  }
}
