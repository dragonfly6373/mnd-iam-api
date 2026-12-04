package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.domain.mfa.dto.EmailVerificationRequest;
import com.mnd.iam.domain.mfa.dto.VerifiedEmail;

/**
 * Email verification (store-api SAD §9; E04-T03 email part; ADR-007, user decision 2026-12-03, Q19): a six-digit code
 * emailed to the address, HMAC-protected, valid for {@code iam.verification.email.code-ttl} (default 10 minutes), one
 * resend per {@code iam.verification.email.resend-interval} (default 1 minute), five failed attempts, consumed once.
 * An address is proof of control only: it is not an identity key and several identities may verify the same one
 * (confirmed by user decision 2026-12-04).
 */
public interface EmailVerificationContract {

  /**
   * Emails a code.
   *
   * @throws com.mnd.iam.common.exception.BadRequestException ({@code 400}) for an address that is not valid
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) when the identity already verified it
   * @throws com.mnd.iam.common.exception.TooManyRequestsException ({@code 429}) inside the resend interval or over ten a day
   * @throws com.mnd.iam.common.exception.ServiceUnavailableException ({@code 503}) without the HMAC secret or a delivery
   *     adapter, or when the delivery fails (the request is then dead and still counts toward the limits)
   */
  EmailVerificationRequest request(String authIdentityId, String emailInput);

  /**
   * Verifies the code once. A wrong code is {@code 400} and counted; the fifth wrong code kills the request; an expired
   * one is {@code 410}; an unknown or foreign verification is {@code 400}; an already verified one is {@code 409}.
   */
  VerifiedEmail complete(String authIdentityId, String verificationId, String code);
}
