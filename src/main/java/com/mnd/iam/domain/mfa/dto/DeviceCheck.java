package com.mnd.iam.domain.mfa.dto;

/**
 * The result of the new-device check at sign-in (store-api ADR-029 §2.5). {@code newDeviceToken} is set only for
 * {@link Outcome#REGISTERED}: the token is returned once and only its SHA-256 hash is stored.
 */
public record DeviceCheck(Outcome outcome, String newDeviceToken) {

  /** What the sign-in flow does next. */
  public enum Outcome {
    /** A known, unexpired device: continue. */
    TRUSTED,
    /** No verified account phone (D1): the device was registered unverified; continue and hand the token to the browser. */
    REGISTERED,
    /** A verified account phone and an unknown, expired, revoked, or unverified device: a phone code is required. */
    CHALLENGE_REQUIRED
  }

  @Override
  public String toString() {
    return "DeviceCheck[outcome=" + outcome + ", newDeviceToken=" + (newDeviceToken == null ? "none" : "[REDACTED]") + "]";
  }
}
