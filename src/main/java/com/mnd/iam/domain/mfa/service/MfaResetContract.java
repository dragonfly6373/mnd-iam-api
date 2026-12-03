package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;

/**
 * Reset of an MFA pairing whose device is lost (E04-T06; user decision 2026-12-03, Q18; source known issue #6). Two
 * paths: self-service by a code sent to the identity's verified account phone (the OTP engine), and an administrative
 * reset by platform staff holding {@code platform.iam.mfa.reset} with a fresh step-up proof. Either removes the TOTP
 * factor and the recovery codes, then revokes every token, ends every session, and revokes every trusted device of the
 * identity. The reset never enables or replaces a factor: the person enrolls again.
 */
public interface MfaResetContract {

  /**
   * Sends a reset code to the verified account phone.
   *
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) without an enabled factor or without a verified phone
   * @throws com.mnd.iam.common.exception.TooManyRequestsException ({@code 429}) over the OTP limits
   * @throws com.mnd.iam.common.exception.ServiceUnavailableException ({@code 503}) when delivery fails
   */
  StepUpOtpRequest requestSelfServiceCode(String authIdentityId);

  /**
   * Verifies the code and resets. Wrong, expired, and used codes follow the OTP engine; a challenge that was not issued
   * for a reset is refused ({@code 403}); {@code 409} when the account phone changed since the send.
   */
  void completeSelfService(String authIdentityId, String challengeId, String code);

  /**
   * Administrative reset: the actor must hold {@code platform.iam.mfa.reset} effectively ({@code 403}), differ from the
   * target ({@code 409}: use self-service), and present a {@code PLATFORM_ROLE_CHANGE} proof bound to
   * {@code mfa-reset:<targetIdentityId>} ({@code 403 STEP_UP_REQUIRED}); the proof is consumed only when the target has
   * an enabled factor ({@code 409} otherwise).
   */
  void adminReset(String actorId, String targetIdentityId, String stepUpProof);

  /** The step-up target an administrative reset of {@code targetIdentityId} binds. */
  static String adminStepUpTarget(String targetIdentityId) {
    return "mfa-reset:" + targetIdentityId;
  }
}
