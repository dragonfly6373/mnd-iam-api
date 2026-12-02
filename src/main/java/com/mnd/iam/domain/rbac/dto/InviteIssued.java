package com.mnd.iam.domain.rbac.dto;

import java.time.OffsetDateTime;

/** The issued invitation; {@code token} is the raw secret, shown once (only its digest is stored). */
public record InviteIssued(String inviteId, String token, OffsetDateTime expiresAt) {

  @Override
  public String toString() {
    return "InviteIssued[inviteId=" + inviteId + ", token=[REDACTED], expiresAt=" + expiresAt + "]";
  }
}
