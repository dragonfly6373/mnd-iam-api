package com.mnd.iam.domain.rbac.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.domain.rbac.dto.InviteIssued;
import com.mnd.iam.domain.rbac.dto.InviteRequest;
import com.mnd.iam.domain.rbac.service.InvitationContract;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Issues staff invitations (E02-T04; chain 3, a person's access token). Acceptance is not a route: the invitee
 * accepts inside the authorization flow, {@code /oauth2/authorize} with {@code invite_token} (ADR-004 D6).
 */
@RestController
@RequestMapping("/invites")
public class InviteController {

  private final InvitationContract invitations;

  InviteController(InvitationContract invitations) {
    this.invitations = invitations;
  }

  @PostMapping
  public ApiResponse<InviteIssued> issue(@AuthenticationPrincipal Jwt token, @RequestBody(required = false) InviteRequest request) {
    return ApiResponse.success(invitations.issue(token.getSubject(), request));
  }
}
