package com.mnd.iam.domain.rbac.repository;

import com.mnd.iam.domain.rbac.model.PlatformRoleAssignment;
import com.mnd.iam.domain.rbac.model.PlatformRoleAssignmentId;
import java.util.Collection;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

/** Platform role assignments (table {@code platform_role_assignment}). */
public interface PlatformRoleAssignmentRepository extends JpaRepository<PlatformRoleAssignment, PlatformRoleAssignmentId> {

  /** The active holders of these roles (the role list). */
  List<PlatformRoleAssignment> findAllById_PlatformRoleIdInAndDeletedAtIsNull(Collection<String> platformRoleIds);
}
