package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.domain.mfa.dto.DeviceCheck;
import com.mnd.iam.domain.mfa.dto.IssuedDevice;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import com.mnd.iam.domain.mfa.dto.TrustedDeviceView;
import java.util.List;

/**
 * Trusted devices and the new-device check (store-api ADR-029 D1, D2, D7; E04-T04). Trust lasts 30 days and slides on
 * use; an identity keeps at most 20 active devices (the least recently seen is revoked). The caller (the sign-in flow)
 * runs {@link #check} only for an identity without an enabled TOTP factor: a TOTP step runs on every login and satisfies
 * the device check (D2). Device tokens are 256 random bits, returned once, stored as a SHA-256 hash, never logged.
 */
public interface TrustedDeviceContract {

  /**
   * Decides what a sign-in with this device token needs. Without a verified account phone (D1) an unknown device is
   * registered unverified and its token returned once. With one, only a device that passed a phone code is trusted.
   */
  DeviceCheck check(String authIdentityId, String deviceToken, String userAgent);

  /**
   * Sends a {@code NEW_DEVICE_LOGIN} code to the verified account phone.
   *
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) without a verified account phone
   * @throws com.mnd.iam.common.exception.TooManyRequestsException ({@code 429}) over the OTP limits
   * @throws com.mnd.iam.common.exception.ServiceUnavailableException ({@code 503}) when delivery fails
   */
  StepUpOtpRequest requestChallenge(String authIdentityId);

  /**
   * Verifies the code, registers a device verified by phone, and returns its token once.
   *
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) when the account phone changed since the send
   */
  IssuedDevice completeChallenge(String authIdentityId, String challengeId, String code, String userAgent);

  /** The identity's active devices, most recently seen first. */
  List<TrustedDeviceView> list(String authIdentityId);

  /**
   * Revokes one of the identity's devices.
   *
   * @throws com.mnd.iam.common.exception.ResourceNotFoundException ({@code 404}) for another identity's or an unknown device
   */
  void revoke(String authIdentityId, String deviceId);

  /**
   * Revokes every trusted device of the identity: an account-phone change or a credential reset (ADR-029 D7).
   * Idempotent; returns how many were revoked. Runs in the caller's transaction when there is one.
   */
  int revokeAll(String authIdentityId, String reason);
}
