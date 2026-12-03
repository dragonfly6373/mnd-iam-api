package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.domain.rbac.repository.UserRbacRoleRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** {@link RoleHolderContract} over {@code user_rbac_role}. */
@Service
class RoleHolderService implements RoleHolderContract {

  private final UserRbacRoleRepository assignments;

  RoleHolderService(UserRbacRoleRepository assignments) {
    this.assignments = assignments;
  }

  @Override
  @Transactional(readOnly = true)
  public boolean holdsAnyRole(String authIdentityId) {
    return authIdentityId != null && !authIdentityId.isBlank()
        && !assignments.findAllById_UserIdAndDeletedAtIsNull(authIdentityId).isEmpty();
  }
}
