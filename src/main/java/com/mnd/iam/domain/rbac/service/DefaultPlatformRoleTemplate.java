package com.mnd.iam.domain.rbac.service;

import java.util.Set;

/** A default platform role created at startup (store-api ADR-036 D4). */
public record DefaultPlatformRoleTemplate(String code, String name, Set<String> permissionCodes) {

  public DefaultPlatformRoleTemplate {
    permissionCodes = Set.copyOf(permissionCodes);
  }
}
