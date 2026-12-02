package com.mnd.iam.domain.mfa.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.domain.mfa.dto.RecoveryCodes;
import com.mnd.iam.domain.mfa.dto.TotpConfirmationRequest;
import com.mnd.iam.domain.mfa.dto.TotpEnrollment;
import com.mnd.iam.domain.mfa.service.TotpContract;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * TOTP enrollment and recovery-code rotation for the signed-in person (store-api SAD §12, E04-T01). The secret, the
 * URI, and the recovery codes appear only in these responses. {@code POST /auth/mfa} (the sign-in step) is not built:
 * it needs the sign-in flow.
 */
@RestController
@RequestMapping("/auth/mfa")
public class MfaEnrollmentController {

  private final TotpContract totp;

  MfaEnrollmentController(TotpContract totp) {
    this.totp = totp;
  }

  @PostMapping("/enrollment")
  @ResponseStatus(HttpStatus.CREATED)
  public ApiResponse<TotpEnrollment> enroll(@AuthenticationPrincipal Jwt token) {
    return ApiResponse.success(totp.enroll(token.getSubject()));
  }

  @PostMapping("/enrollment/confirmation")
  public ApiResponse<RecoveryCodes> confirm(@AuthenticationPrincipal Jwt token,
      @RequestBody TotpConfirmationRequest request) {
    return ApiResponse.success(totp.confirmEnrollment(token.getSubject(), request.factorId(), request.code()));
  }

  @PostMapping("/recovery-codes/rotation")
  public ApiResponse<RecoveryCodes> rotate(@AuthenticationPrincipal Jwt token) {
    return ApiResponse.success(totp.rotateRecoveryCodes(token.getSubject()));
  }
}
