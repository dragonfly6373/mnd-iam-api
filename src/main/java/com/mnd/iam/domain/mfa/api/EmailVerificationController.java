package com.mnd.iam.domain.mfa.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.domain.mfa.dto.EmailVerificationBodies;
import com.mnd.iam.domain.mfa.dto.EmailVerificationRequest;
import com.mnd.iam.domain.mfa.dto.VerifiedEmail;
import com.mnd.iam.domain.mfa.service.EmailVerificationContract;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/** Email verification routes (E04-T03 email part, ADR-007): a person proves control of an email address. */
@RestController
public class EmailVerificationController {

  private final EmailVerificationContract emails;

  EmailVerificationController(EmailVerificationContract emails) {
    this.emails = emails;
  }

  @PostMapping("/auth/email-verification")
  public ApiResponse<EmailVerificationRequest> request(@AuthenticationPrincipal Jwt token,
      @RequestBody(required = false) EmailVerificationBodies.Request body) {
    require(body != null);
    return ApiResponse.success(emails.request(token.getSubject(), body.email()));
  }

  @PostMapping("/auth/email-verification/completion")
  public ApiResponse<VerifiedEmail> complete(@AuthenticationPrincipal Jwt token,
      @RequestBody(required = false) EmailVerificationBodies.Completion body) {
    require(body != null);
    return ApiResponse.success(emails.complete(token.getSubject(), body.verificationId(), body.code()));
  }

  private static void require(boolean present) {
    if (!present) {
      throw new BadRequestException("A request body is required");
    }
  }
}
