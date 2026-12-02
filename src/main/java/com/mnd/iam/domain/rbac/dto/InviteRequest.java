package com.mnd.iam.domain.rbac.dto;

import java.time.OffsetDateTime;
import java.util.List;

/** A new staff invitation (store-api {@code InviteRequest}): the invitee's email, store role ids of one store, and a future expiry. */
public record InviteRequest(String email, List<String> roleIds, OffsetDateTime expiresAt) {

  @Override
  public String toString() {
    return "InviteRequest[email=[REDACTED], roleIds=" + roleIds + ", expiresAt=" + expiresAt + "]";
  }
}
