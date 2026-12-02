package com.mnd.iam.domain.mfa.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.domain.mfa.dto.StepUpBodies;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import com.mnd.iam.domain.mfa.dto.StepUpProof;
import com.mnd.iam.domain.mfa.service.StepUpContract;
import java.util.Map;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Step-up routes (E04-T05): a person earns a proof with a phone code or a TOTP code ({@code /auth/step-up/**}, chain 3, a
 * person's token only), and a downstream service consumes it for that person ({@code POST /system/step-up/consume}, a
 * client-credentials token with scope {@code iam.step_up.consume}; plan P4-A: single use is decided centrally).
 */
@RestController
public class StepUpController {

  private final StepUpContract stepUp;

  StepUpController(StepUpContract stepUp) {
    this.stepUp = stepUp;
  }

  @PostMapping("/auth/step-up")
  public ApiResponse<StepUpOtpRequest> request(@AuthenticationPrincipal Jwt token,
      @RequestBody(required = false) StepUpBodies.Request body) {
    require(body != null);
    return ApiResponse.success(stepUp.requestOtp(token.getSubject(), body.action(), body.targetRef()));
  }

  @PostMapping("/auth/step-up/completion")
  public ApiResponse<StepUpProof> complete(@AuthenticationPrincipal Jwt token,
      @RequestBody(required = false) StepUpBodies.Completion body) {
    require(body != null);
    return ApiResponse.success(stepUp.completeOtp(token.getSubject(), body.challengeId(), body.code()));
  }

  @PostMapping("/auth/step-up/totp")
  public ApiResponse<StepUpProof> completeTotp(@AuthenticationPrincipal Jwt token,
      @RequestBody(required = false) StepUpBodies.Totp body) {
    require(body != null);
    return ApiResponse.success(stepUp.completeTotp(token.getSubject(), body.action(), body.targetRef(), body.code()));
  }

  @PostMapping("/system/step-up/consume")
  public ApiResponse<Map<String, Boolean>> consume(@RequestBody(required = false) StepUpBodies.Consume body) {
    require(body != null);
    stepUp.consume(body.authIdentityId(), body.action(), body.targetRef(), body.proof());
    return ApiResponse.success(Map.of("consumed", true));
  }

  private static void require(boolean present) {
    if (!present) {
      throw new BadRequestException("A request body is required");
    }
  }
}
