package com.mnd.iam.domain.rbac.dto;

import java.util.List;
import java.util.Map;

/**
 * The effective permissions of one auth identity (store-api SAD §13 hot-path contract): wire codes, sorted,
 * stores in id order. Platform codes are present only for an active staff user with an enabled MFA factor.
 * Carries no role ids, names, or personal data.
 *
 * @param storePermissions store id to its non-empty, sorted permission codes
 * @param platformPermissions sorted platform permission codes
 */
public record ResolvedPermissions(String authIdentityId, Map<String, List<String>> storePermissions,
    List<String> platformPermissions) {

  public ResolvedPermissions {
    storePermissions = Map.copyOf(storePermissions);
    platformPermissions = List.copyOf(platformPermissions);
  }

  /** The codes held in one store; empty when none. */
  public List<String> inStore(String storeId) {
    return storePermissions.getOrDefault(storeId, List.of());
  }
}
