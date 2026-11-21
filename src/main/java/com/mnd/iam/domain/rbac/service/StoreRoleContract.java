package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.domain.rbac.dto.StoreRoleCreateRequest;
import com.mnd.iam.domain.rbac.dto.StoreRoleGrantView;
import com.mnd.iam.domain.rbac.dto.StoreRoleUpdateRequest;
import com.mnd.iam.domain.rbac.dto.StoreRoleView;
import java.util.List;

/**
 * Role management and grants within one store (store-api {@code StoreRoleContract}, ADR-028 §3.6).
 * Every method takes the acting auth identity and checks its permissions in {@code storeId} before
 * it looks up the target role or user ({@code 403}). A role of another store is {@code 404}.
 * Changes that could remove the last {@code store.roles.manage} holder are {@code 409}.
 */
public interface StoreRoleContract {

  /** Requires {@code store.roles.manage} or {@code store.roles.grant}. Sorted by code. */
  List<StoreRoleView> listRoles(String actorId, String storeId);

  /** Requires {@code store.roles.manage}; the permissions must be a subset of the actor's. */
  StoreRoleView createRole(String actorId, String storeId, StoreRoleCreateRequest request);

  /** Requires {@code store.roles.manage}; the new permissions must be a subset of the actor's. */
  StoreRoleView updateRole(String actorId, String storeId, String roleId, StoreRoleUpdateRequest request);

  /** Requires {@code store.roles.manage}; also revokes the role's grants. */
  void deleteRole(String actorId, String storeId, String roleId);

  /** Requires {@code store.roles.grant}; the role's permissions must be a subset of the actor's. */
  StoreRoleGrantView grantRole(String actorId, String storeId, String roleId, String userId);

  /** Requires {@code store.roles.grant}; the role's permissions must be a subset of the actor's. */
  void revokeRole(String actorId, String storeId, String roleId, String userId);
}
