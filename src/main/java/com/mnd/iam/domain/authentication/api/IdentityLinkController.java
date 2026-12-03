package com.mnd.iam.domain.authentication.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.domain.authentication.dto.IdentityLinkBodies;
import com.mnd.iam.domain.authentication.service.MiniAppIdentityLinkContract;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * The Mini App identity link (E04-T07; store-api ADR-049 D4): a signed-in Zalo-only person proves the phone through Zalo,
 * receives a code at the existing account's phone, and links. Person routes of chain 3.
 */
@RestController
public class IdentityLinkController {

  private final MiniAppIdentityLinkContract link;

  IdentityLinkController(MiniAppIdentityLinkContract link) {
    this.link = link;
  }

  @PostMapping("/auth/identity-link")
  public ApiResponse<StepUpOtpRequest> request(@AuthenticationPrincipal Jwt token,
      @RequestBody(required = false) IdentityLinkBodies.Request body) {
    require(body != null);
    return ApiResponse.success(link.request(token.getSubject(), body.zaloAccessToken(), body.phoneToken()));
  }

  @PostMapping("/auth/identity-link/completion")
  public ApiResponse<IdentityLinkBodies.Linked> complete(@AuthenticationPrincipal Jwt token,
      @RequestBody(required = false) IdentityLinkBodies.Completion body) {
    require(body != null);
    link.complete(token.getSubject(), body.challengeId(), body.code());
    return ApiResponse.success(new IdentityLinkBodies.Linked(true));
  }

  private static void require(boolean present) {
    if (!present) {
      throw new BadRequestException("A request body is required");
    }
  }
}
