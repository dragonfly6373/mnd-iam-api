package com.mnd.iam.domain.mfa.dto;

/**
 * The result of the new-device check at sign-in (store-api ADR-029 §2.5). The check never registers a device: trusting
 * one needs the user's explicit choice (user decision 2026-12-03, see {@code TrustedDeviceContract#completeChallenge}).
 */
public record DeviceCheck(Outcome outcome) {

  /** What the sign-in flow does next. */
  public enum Outcome {
    /** A known, unexpired device that the user chose to trust: continue. */
    TRUSTED,
    /** No verified account phone (D1): there is nothing to verify against; continue. No device is registered. */
    NO_CHECK_POSSIBLE,
    /** A verified account phone and an unknown, expired, revoked, or unverified device: a phone code is required. */
    CHALLENGE_REQUIRED
  }
}
