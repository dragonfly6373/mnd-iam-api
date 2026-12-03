package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;

/**
 * Explicit, signed-in, OTP-proven link of a Zalo-only Mini App identity to the existing owner of the phone it just proved
 * through Zalo; never automatic (store-api ADR-049 D4, ADR-071; user decision 2026-12-03, Q15). The conflicts carry their
 * reason as the message: {@code notAZaloOnlyIdentity}, {@code holdsRole}, {@code noPhoneHolder}, {@code targetHasZalo},
 * {@code phoneHolderChanged}, {@code targetUnavailable}.
 */
public interface MiniAppIdentityLinkContract {

  /**
   * Checks the caller and sends an {@code IDENTITY_LINK} code to the account phone of the identity that holds the phone in
   * the phone token. The holder is not named in the answer.
   *
   * @throws com.mnd.iam.common.exception.BadRequestException ({@code 400}) {@code invalidPhoneToken}
   * @throws com.mnd.iam.common.exception.ForbiddenException ({@code 403}) when the Zalo token is not the caller's own
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) with a reason above
   * @throws com.mnd.iam.common.exception.ServiceUnavailableException ({@code 503}) when Zalo or the feature is unavailable
   */
  StepUpOtpRequest request(String callerId, String zaloAccessToken, String phoneToken);

  /**
   * Verifies the code and, in one transaction, moves the caller's Zalo binding to the holder, soft-deletes the Zalo-only
   * identity, releases its phone, revokes its trusted devices and all its tokens and sessions.
   *
   * @return the id of the identity the sign-in now belongs to
   */
  String complete(String callerId, String challengeId, String code);
}
