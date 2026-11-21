package com.mnd.iam.domain.rbac.dto;

import java.util.List;

/**
 * Outcome of provisioning a store's default roles.
 *
 * @param createdRoleCodes default roles that were missing and have been created
 * @param ownerGranted true when the owner role was granted in this call
 */
public record StoreRoleProvisioningResult(
    String storeId, String ownerAuthIdentityId, List<String> createdRoleCodes, boolean ownerGranted) {

  public StoreRoleProvisioningResult {
    createdRoleCodes = List.copyOf(createdRoleCodes);
  }
}
