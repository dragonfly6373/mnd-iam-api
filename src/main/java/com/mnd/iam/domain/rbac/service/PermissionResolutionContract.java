package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.domain.rbac.dto.ResolvedPermissions;

/**
 * Read-only, lock-free permission resolution for one identity (store-api SAD §13). Used per request by the
 * REST chain (E03-T08), by {@code GET /iam/me}, and by the token claims (E03-T05), so all of them agree.
 */
public interface PermissionResolutionContract {

  /**
   * Store permissions per store and the effective platform permissions. Excludes soft-deleted roles,
   * permissions, and grants; a soft-deleted {@code user} profile holds no store permissions, an identity
   * without a profile keeps its grants; a blank id resolves to nothing. Stores are not checked for existence.
   */
  ResolvedPermissions resolve(String authIdentityId);
}
