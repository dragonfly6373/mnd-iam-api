package com.mnd.iam.domain.rbac.repository;

import com.mnd.iam.domain.rbac.model.PlatformRoleAuditEntry;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/** Change history of platform roles (table {@code platform_role_audit}). */
public interface PlatformRoleAuditRepository extends JpaRepository<PlatformRoleAuditEntry, String> {

  /** Newest first; an empty filter ({@code ""}) matches everything. */
  @Query("select entry from PlatformRoleAuditEntry entry "
      + "where (:roleId = '' or entry.platformRoleId = :roleId) and (:userId = '' or entry.userId = :userId) "
      + "order by entry.at desc, entry.id desc")
  Page<PlatformRoleAuditEntry> search(@Param("roleId") String roleId, @Param("userId") String userId, Pageable pageable);
}
