package com.mnd.iam.domain.mfa.api;

import com.mnd.iam.domain.mfa.service.MfaResetContract;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Administrative MFA reset (E04-T06, user decision 2026-12-03, Q18): platform support resets another person's
 * authenticator when self-service is unavailable. The self-service path is a sign-in page, not an API route.
 */
@RestController
public class MfaResetController {

  static final String STEP_UP_HEADER = "X-Step-Up-Token";

  private final MfaResetContract reset;

  MfaResetController(MfaResetContract reset) {
    this.reset = reset;
  }

  @PostMapping("/system/iam/identities/{identityId}/mfa-reset")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  public void reset(@AuthenticationPrincipal Jwt token, @PathVariable String identityId,
      @RequestHeader(name = STEP_UP_HEADER, required = false) String stepUp) {
    reset.adminReset(token.getSubject(), identityId, stepUp);
  }
}
