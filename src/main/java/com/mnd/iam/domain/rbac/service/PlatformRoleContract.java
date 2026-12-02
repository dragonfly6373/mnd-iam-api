package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.domain.rbac.dto.PlatformRoleAssignmentView;
import com.mnd.iam.domain.rbac.dto.PlatformRoleView;
import java.util.List;

/**
 * Platform role administration (store-api ADR-036 D7, D9). Every call needs {@code platform.roles.grant}
 * held effectively by the acting identity (an active staff user with an enabled MFA factor); grant and
 * revoke also need a fresh {@code PLATFORM_ROLE_CHANGE} step-up proof bound to {@code roleId:userId}.
 */
public interface PlatformRoleContract {

  List<PlatformRoleView> list(String actorId);

  PlatformRoleAssignmentView grant(String actorId, String roleId, String userId, String stepUpProof);

  void revoke(String actorId, String roleId, String userId, String stepUpProof);
}
