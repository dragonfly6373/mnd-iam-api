package com.mnd.iam.domain.authentication.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.domain.authentication.dto.CurrentIdentityView;
import com.mnd.iam.domain.authentication.service.CurrentIdentityContract;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** {@code GET /iam/me}: the caller's identity and permissions (a person's access token; chain 3). */
@RestController
@RequestMapping("/iam/me")
public class CurrentIdentityController {

  private final CurrentIdentityContract identities;

  CurrentIdentityController(CurrentIdentityContract identities) {
    this.identities = identities;
  }

  @GetMapping
  public ApiResponse<CurrentIdentityView> me(@AuthenticationPrincipal Jwt token) {
    return ApiResponse.success(identities.describe(token.getSubject()));
  }
}
