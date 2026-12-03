package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.domain.mfa.dto.RecoveryCodes;
import com.mnd.iam.domain.mfa.dto.TotpEnrollment;

/**
 * The local MFA factor: TOTP with recovery codes (store-api SAD §12, E04-T01). Every operation locks the identity
 * row first and then its factor, in that order, so concurrent calls serialize. Wrong codes are {@code 401}; five
 * failures lock the factor for 15 minutes.
 */
public interface TotpContract {

  /**
   * Creates a pending factor (replacing an expired or unconfirmed one) and returns its secret and
   * {@code otpauth://} URI once. {@code 409} when a factor is already enabled; {@code 503} when
   * {@code iam.mfa.encryption-secret} is not configured; {@code 401} for an unknown identity.
   */
  TotpEnrollment enroll(String authIdentityId);

  /**
   * Enables the pending factor when {@code code} proves possession and returns ten recovery codes once. {@code 410}
   * after the 10-minute enrollment window; {@code 401} for a wrong code, another identity's factor, or a lock.
   */
  RecoveryCodes confirmEnrollment(String authIdentityId, String factorId, String code);

  /** Invalidates every remaining recovery code and returns ten fresh ones; needs an enabled factor ({@code 401}). */
  RecoveryCodes rotateRecoveryCodes(String authIdentityId);

  /**
   * The second step of sign-in: exactly one of a TOTP code or a recovery code (the other {@code null} or blank).
   * A TOTP counter is accepted only once and only after the last accepted one; a recovery code is consumed.
   *
   * @throws com.mnd.iam.common.exception.UnauthorizedException for anything that does not verify, including a locked factor
   */
  void verifyLogin(String authIdentityId, String totpCode, String recoveryCode);

  /**
   * Removes the identity's TOTP factor (pending or enabled, locked or not) and every recovery code (E04-T06, user
   * decision 2026-12-03, Q18). Locks the identity row first. Returns whether an enabled factor was removed; idempotent.
   * The caller owns the authorization and the revocation of tokens, sessions, and trusted devices.
   */
  boolean removeFactors(String authIdentityId);

  /** TOTP-only check for step-up (E04-T05); {@code false} for a wrong code, no factor, or a lock. Counts failures. */
  boolean verifyStepUpCode(String authIdentityId, String totpCode);
}
