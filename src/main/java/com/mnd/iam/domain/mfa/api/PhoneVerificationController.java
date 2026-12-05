package com.mnd.iam.domain.mfa.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.domain.mfa.dto.PhoneVerificationBodies;
import com.mnd.iam.domain.mfa.dto.PhoneVerificationRequest;
import com.mnd.iam.domain.mfa.dto.VerifiedPhone;
import com.mnd.iam.domain.mfa.service.PhoneVerificationContract;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

/**
 * Phone verification routes (E04-T03): a person verifies an account or contact phone ({@code /auth/phone-verification/**},
 * chain 3), and a downstream service asks whether a person owns a verified phone ({@code POST /system/phone-verification/lookup},
 * client credentials with scope {@code iam.phone_verification.read}) before it stores the verification id.
 */
@RestController
public class PhoneVerificationController {

  private final PhoneVerificationContract phones;

  PhoneVerificationController(PhoneVerificationContract phones) {
    this.phones = phones;
  }

  @PostMapping("/auth/phone-verification")
  public ApiResponse<PhoneVerificationRequest> request(@AuthenticationPrincipal Jwt token,
      @RequestHeader(value = "X-Step-Up-Token", required = false) String stepUpToken,
      @RequestBody(required = false) PhoneVerificationBodies.Request body) {
    require(body != null);
    return ApiResponse.success(phones.request(token.getSubject(), body.phoneNumber(), body.kind(), stepUpToken));
  }

  @PostMapping("/auth/phone-verification/completion")
  public ApiResponse<VerifiedPhone> complete(@AuthenticationPrincipal Jwt token,
      @RequestBody(required = false) PhoneVerificationBodies.Completion body) {
    require(body != null);
    return ApiResponse.success(phones.complete(token.getSubject(), body.challengeId(), body.code()));
  }

  @PostMapping("/system/phone-verification/lookup")
  public ApiResponse<PhoneVerificationBodies.LookupResult> lookup(
      @RequestBody(required = false) PhoneVerificationBodies.Lookup body) {
    require(body != null);
    if (isBlank(body.authIdentityId()) || isBlank(body.phoneNumber()) || body.kind() == null) {
      throw new BadRequestException("authIdentityId, phoneNumber and kind are required");
    }
    VerifiedPhone found = phones.findVerified(body.authIdentityId(), body.phoneNumber(), body.kind()).orElse(null);
    return ApiResponse.success(new PhoneVerificationBodies.LookupResult(found != null, found));
  }

  private static boolean isBlank(String value) {
    return value == null || value.isBlank();
  }

  private static void require(boolean present) {
    if (!present) {
      throw new BadRequestException("A request body is required");
    }
  }
}
