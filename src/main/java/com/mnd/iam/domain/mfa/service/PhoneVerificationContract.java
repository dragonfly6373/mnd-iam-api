package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.domain.mfa.dto.PhoneKind;
import com.mnd.iam.domain.mfa.dto.PhoneVerificationRequest;
import com.mnd.iam.domain.mfa.dto.VerifiedPhone;
import java.util.Optional;

/**
 * Phone verification (store-api ADR-029 phase 1; E04-T03). An account phone belongs to at most one active identity
 * and replacing it needs an {@code ACCOUNT_PHONE_CHANGE} step-up proof; a contact phone may be shared. Only
 * Vietnamese mobiles can be verified (Zalo is the only channel).
 */
public interface PhoneVerificationContract {

  /**
   * Sends a code to the phone. Replacing a verified account phone needs {@code stepUpProof} (the
   * {@code X-Step-Up-Token}); it is consumed once the code is sent, so a rate-limited or undeliverable send keeps it
   * usable.
   *
   * @throws com.mnd.iam.common.exception.BadRequestException ({@code 400}) for a phone that is not a Vietnamese mobile
   * @throws com.mnd.iam.common.exception.ForbiddenException ({@code 403 STEP_UP_REQUIRED}) for a replacement without a proof
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) when the phone is already the account phone
   * @throws com.mnd.iam.common.exception.TooManyRequestsException ({@code 429}) over the OTP limits
   * @throws com.mnd.iam.common.exception.ServiceUnavailableException ({@code 503}) when delivery fails
   */
  PhoneVerificationRequest request(String authIdentityId, String phoneInput, PhoneKind kind, String stepUpProof);

  /**
   * Verifies the code and records the phone. An account phone replaces the old one, revokes every trusted device and
   * (for a replacement) every token of the identity. {@code 409} when another identity owns the phone or the account
   * phone changed since the code was sent; wrong, expired, and used codes follow the OTP engine.
   */
  VerifiedPhone complete(String authIdentityId, String challengeId, String code);

  /** The identity's own active verification of this phone, or empty for an invalid, unverified, or foreign number. */
  Optional<VerifiedPhone> findVerified(String authIdentityId, String phoneInput, PhoneKind kind);
}
