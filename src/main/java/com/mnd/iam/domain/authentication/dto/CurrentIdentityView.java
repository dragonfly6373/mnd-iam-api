package com.mnd.iam.domain.authentication.dto;

import java.util.List;

/**
 * {@code GET /iam/me} (store-api ADR-038 D10): the caller's own identity and permissions. {@code userId} and
 * {@code email} are null without an active staff profile (a customer). Personal data: the email is never rendered by
 * {@code toString}. Permission lists are sorted; stores are in id order.
 */
public record CurrentIdentityView(String authIdentityId, String userId, String email, boolean phoneVerified,
    boolean mfaEnabled, List<String> platformPermissions, List<StorePermissions> stores) {

  public CurrentIdentityView {
    platformPermissions = List.copyOf(platformPermissions);
    stores = List.copyOf(stores);
  }

  /** The codes the caller holds in one store. */
  public record StorePermissions(String storeId, List<String> permissions) {

    public StorePermissions {
      permissions = List.copyOf(permissions);
    }
  }

  @Override
  public String toString() {
    return "CurrentIdentityView[authIdentityId=" + authIdentityId + ", personalData=[redacted]]";
  }
}
