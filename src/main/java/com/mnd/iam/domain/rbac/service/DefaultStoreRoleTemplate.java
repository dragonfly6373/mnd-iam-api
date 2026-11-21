package com.mnd.iam.domain.rbac.service;

import java.util.Set;

/**
 * A default role copied into every provisioned store (store-api ADR-028 §3.4). Permissions are held
 * as codes, so a template naming an unknown code is caught by the startup verifier.
 */
public record DefaultStoreRoleTemplate(String code, String name, Set<String> permissionCodes) {

  public DefaultStoreRoleTemplate {
    permissionCodes = Set.copyOf(permissionCodes);
  }
}
