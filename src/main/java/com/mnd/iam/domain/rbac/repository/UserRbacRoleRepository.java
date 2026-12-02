package com.mnd.iam.domain.rbac.repository;

import com.mnd.iam.domain.rbac.model.UserRbacRole;
import com.mnd.iam.domain.rbac.model.UserRbacRoleId;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserRbacRoleRepository extends JpaRepository<UserRbacRole, UserRbacRoleId> {

  List<UserRbacRole> findAllById_RbacRoleIdAndDeletedAtIsNull(String rbacRoleId);

  List<UserRbacRole> findAllById_UserIdAndDeletedAtIsNull(String userId);
}
