package com.mnd.iam.domain.rbac.dto;

import java.util.List;

/** A store role as returned by the role API; permissions are sorted codes. */
public record StoreRoleView(
    String id, String storeId, String code, String name, String description, List<String> permissions) {

  public StoreRoleView {
    permissions = List.copyOf(permissions);
  }
}
