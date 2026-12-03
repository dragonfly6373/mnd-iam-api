package com.mnd.iam.domain.authentication.dto;

/** {@code POST /system/zalo-mini-app/location} (ADR-006 D9): both tokens are single-purpose secrets; {@code toString} hides them. */
public record ZaloLocationRequest(String zaloAccessToken, String locationToken) {

  public static final int MAX_LENGTH = 4096;

  @Override
  public String toString() {
    return "ZaloLocationRequest[redacted]";
  }
}
