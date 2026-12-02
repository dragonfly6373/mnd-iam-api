package com.mnd.iam.domain.apikey.dto;

import java.time.OffsetDateTime;

/** The creation response: the only place the complete credential ever appears. Its string form redacts it. */
public record CreatedApiKey(String id, String credential, ApiKeyType type, String title, String redacted,
    OffsetDateTime createdAt) {

  @Override
  public String toString() {
    return "CreatedApiKey[id=" + id + ", type=" + type + ", credential=[REDACTED]]";
  }
}
