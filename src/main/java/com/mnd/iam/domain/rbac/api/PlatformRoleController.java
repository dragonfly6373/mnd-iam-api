package com.mnd.iam.domain.rbac.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.domain.rbac.dto.PlatformAssignmentRequest;
import com.mnd.iam.domain.rbac.dto.PlatformRoleAssignmentView;
import com.mnd.iam.domain.rbac.dto.PlatformRoleView;
import com.mnd.iam.domain.rbac.service.PlatformRoleContract;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Platform-role routes (store-api SAD §12; E02-T02 routes). Grant and revoke carry the step-up proof in
 * {@code X-Step-Up-Token}; until E04-T05 every proof is refused ({@code 403}, fail closed).
 */
@RestController
@RequestMapping("/system/iam/platform-roles")
public class PlatformRoleController {

  static final String STEP_UP_HEADER = "X-Step-Up-Token";

  private final PlatformRoleContract roles;

  PlatformRoleController(PlatformRoleContract roles) {
    this.roles = roles;
  }

  @GetMapping
  public ApiResponse<List<PlatformRoleView>> list(@AuthenticationPrincipal Jwt token) {
    return ApiResponse.success(roles.list(token.getSubject()));
  }

  @PostMapping("/{roleId}/assignments")
  @ResponseStatus(HttpStatus.CREATED)
  public ApiResponse<PlatformRoleAssignmentView> grant(@AuthenticationPrincipal Jwt token, @PathVariable String roleId,
      @RequestBody PlatformAssignmentRequest request,
      @RequestHeader(name = STEP_UP_HEADER, required = false) String stepUp) {
    return ApiResponse.success(roles.grant(token.getSubject(), roleId, request.userId(), stepUp));
  }

  @DeleteMapping("/{roleId}/assignments/{userId}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  public void revoke(@AuthenticationPrincipal Jwt token, @PathVariable String roleId, @PathVariable String userId,
      @RequestHeader(name = STEP_UP_HEADER, required = false) String stepUp) {
    roles.revoke(token.getSubject(), roleId, userId, stepUp);
  }
}
