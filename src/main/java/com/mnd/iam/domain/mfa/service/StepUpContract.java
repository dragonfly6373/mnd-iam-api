package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import com.mnd.iam.domain.mfa.dto.StepUpProof;

/**
 * Step-up for critical changes (store-api ADR-029 §2.6; E04-T05): a human session earns a short-lived, single-use proof
 * bound to one identity, action, and target, and the owning service consumes it before the mutation. API keys and
 * machine clients cannot step up. A rejection is {@code 403 STEP_UP_REQUIRED} on the caller's side and a {@code WARNING}
 * in the log; the proof and the code are never logged.
 */
public interface StepUpContract {

  /**
   * Sends a {@code STEP_UP} code to the identity's verified account phone for {@code action} and {@code targetRef}.
   *
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) without a verified account phone
   */
  StepUpOtpRequest requestOtp(String authIdentityId, StepUpAction action, String targetRef);

  /**
   * Completes a phone step-up: verifies the code of {@code challengeId} and returns the proof, once.
   *
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) when the account phone changed since the send
   */
  StepUpProof completeOtp(String authIdentityId, String challengeId, String code);

  /**
   * Identity link (store-api ADR-049 D4): sends an {@code IDENTITY_LINK} code to the verified account phone of
   * {@code holderId}, the identity the caller wants to link to; the challenge is the caller's ({@code actorId}) and binds
   * the holder as the proof target.
   *
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) when the holder has no verified phone
   */
  StepUpOtpRequest requestOtpToHolderOfLinkedPhone(String actorId, String holderId);

  /**
   * Completes that step-up: verifies the code and returns a single-use {@code IDENTITY_LINK} proof for the caller, with
   * the holder id as target.
   *
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) when the holder's phone changed since the send
   */
  StepUpProof completeOtpOfLinkedPhone(String actorId, String challengeId, String code);

  /**
   * Completes a TOTP step-up (recovery codes are not accepted; the login factor's replay guard and lockout apply).
   *
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) without an enabled factor
   * @throws com.mnd.iam.common.exception.BadRequestException ({@code 400}) for a wrong code
   */
  StepUpProof completeTotp(String authIdentityId, StepUpAction action, String targetRef, String code);

  /**
   * Validates and consumes a proof in the caller's transaction, under a row lock. A missing, unknown, expired, used, or
   * mismatched proof fails with {@code 403} and is not consumed.
   */
  void consume(String authIdentityId, StepUpAction action, String targetRef, String proof);

  /**
   * Checks, without consuming, that the proof would be accepted now (same {@code 403} and {@code WARNING} as
   * {@link #consume} when not). For a caller that must do slow or fallible work before it consumes (a send that may be
   * rate limited keeps the proof usable); it must then call {@link #consume} itself.
   */
  void assertUsable(String authIdentityId, StepUpAction action, String targetRef, String proof);
}
