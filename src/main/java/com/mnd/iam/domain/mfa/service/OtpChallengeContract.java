package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.domain.mfa.dto.IssuedOtpChallenge;
import com.mnd.iam.domain.mfa.dto.OtpPurpose;
import com.mnd.iam.domain.mfa.dto.VerifiedOtpChallenge;
import java.util.Map;

/**
 * The OTP engine (store-api ADR-029; E04-T02): six-digit codes, five minutes, three attempts, a 60-second resend
 * cooldown, two sends per five minutes and five per day (each by phone and by identity, soft-deleted rows included).
 * Callers own the purpose-specific outcome (phone verified, device trusted, step-up proof).
 */
public interface OtpChallengeContract {

  /**
   * Creates a challenge, records its delivery in the outbox, and sends the code (the adapter has five seconds).
   *
   * @throws com.mnd.iam.common.exception.BadRequestException for a phone that is not E.164
   * @throws com.mnd.iam.common.exception.TooManyRequestsException ({@code 429}) over a limit
   * @throws com.mnd.iam.common.exception.ServiceUnavailableException ({@code 503}) without the HMAC secret or a delivery
   *     adapter, or when the delivery fails or times out (the challenge is then dead but still counts toward the limits)
   */
  IssuedOtpChallenge issue(String authIdentityId, OtpPurpose purpose, String phoneE164, Map<String, String> binding);

  /**
   * Verifies and consumes a challenge once. A wrong code is counted ({@code 400}); the third wrong code kills the
   * challenge; an expired one is {@code 410}, a used one {@code 409}.
   */
  VerifiedOtpChallenge verify(String authIdentityId, String challengeId, OtpPurpose purpose, String code);
}
