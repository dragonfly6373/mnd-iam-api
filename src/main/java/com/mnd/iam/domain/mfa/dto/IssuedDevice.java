package com.mnd.iam.domain.mfa.dto;

import java.time.OffsetDateTime;

/** A device trusted after a phone code: the token is shown once. */
public record IssuedDevice(String deviceId, String deviceToken, OffsetDateTime trustedUntil) {
  @Override
  public String toString() {
    return "IssuedDevice[deviceId=" + deviceId + ", deviceToken=[REDACTED]]";
  }
}
