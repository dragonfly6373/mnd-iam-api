package com.mnd.iam.domain.rbac.repository;

import com.mnd.iam.common.persistence.SoftDeleteRepository;
import com.mnd.iam.domain.rbac.model.PlatformRole;
import jakarta.persistence.LockModeType;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/** Platform roles; the queries are store-api's {@code PlatformRoleRepository} (E02-T02). */
public interface PlatformRoleRepository extends SoftDeleteRepository<PlatformRole, String> {

  Optional<PlatformRole> findByCodeAndDeletedAtIsNull(String code);

  List<PlatformRole> findAllByDeletedAtIsNullOrderByCodeAsc();

  /**
   * Locks every active platform role. Each grant and revoke takes this lock first, so the last-manager
   * check runs one change at a time.
   */
  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select role from PlatformRole role where role.deletedAt is null order by role.id")
  List<PlatformRole> lockAllActive();

  /**
   * The platform permission codes the identity holds through active roles and assignments. Whether
   * the identity is an active staff user is checked by the caller through the identity contract.
   */
  @Query("select distinct permission.id.permission "
      + "from PlatformRoleAssignment assignment, PlatformRole role, PlatformRolePermission permission "
      + "where assignment.id.userId = :userId "
      + "and assignment.id.platformRoleId = role.id "
      + "and permission.id.platformRoleId = role.id "
      + "and assignment.deletedAt is null "
      + "and role.deletedAt is null "
      + "and permission.deletedAt is null")
  List<String> findPermissionCodesHeld(@Param("userId") String userId);

  /**
   * Ids assigned a role that carries the permission (active rows only). The caller keeps only active
   * staff identities (the last-manager guard); MFA is not counted.
   */
  @Query("select distinct assignment.id.userId "
      + "from PlatformRoleAssignment assignment, PlatformRole role, PlatformRolePermission permission "
      + "where assignment.id.platformRoleId = role.id "
      + "and permission.id.platformRoleId = role.id "
      + "and permission.id.permission = :permission "
      + "and assignment.deletedAt is null "
      + "and role.deletedAt is null "
      + "and permission.deletedAt is null")
  List<String> findHolderIds(@Param("permission") String permission);
}
