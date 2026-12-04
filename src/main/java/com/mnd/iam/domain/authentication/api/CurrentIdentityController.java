package com.mnd.iam.domain.authentication.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.domain.authentication.dto.CurrentIdentityView;
import com.mnd.iam.domain.authentication.service.CurrentIdentityContract;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * {@code GET /iam/me}: the caller's identity and permissions (a person's access token; chain 3). {@code GET /system/iam/me}
 * is an alias with the same view, envelope, and rule (user decision 2026-12-04, D4): the gateway rule 25 reaches it
 * as {@code /api/system/iam/me} for the system web app.
 */
@RestController
public class CurrentIdentityController {

  private final CurrentIdentityContract identities;

  CurrentIdentityController(CurrentIdentityContract identities) {
    this.identities = identities;
  }

  @GetMapping({"/iam/me", "/system/iam/me"})
  public ApiResponse<CurrentIdentityView> me(@AuthenticationPrincipal Jwt token) {
    return ApiResponse.success(identities.describe(token.getSubject()));
  }
}
