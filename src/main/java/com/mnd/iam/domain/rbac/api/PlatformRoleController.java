package com.mnd.iam.domain.rbac.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.domain.rbac.dto.PlatformAssignmentRequest;
import com.mnd.iam.domain.rbac.dto.PlatformRoleAssignmentView;
import com.mnd.iam.domain.rbac.dto.PlatformRoleAuditPage;
import com.mnd.iam.domain.rbac.dto.PlatformRoleAuditView;
import com.mnd.iam.domain.rbac.dto.PlatformRolePermissionRequest;
import com.mnd.iam.domain.rbac.dto.PlatformRoleView;
import com.mnd.iam.common.api.PaginationMetadata;
import com.mnd.iam.domain.rbac.service.PlatformRoleContract;
import com.mnd.iam.domain.rbac.service.PlatformRolePermissionContract;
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
import org.springframework.web.bind.annotation.RequestParam;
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
  private final PlatformRolePermissionContract rolePermissions;

  PlatformRoleController(PlatformRoleContract roles, PlatformRolePermissionContract rolePermissions) {
    this.roles = roles;
    this.rolePermissions = rolePermissions;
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

  /** Adds a catalog permission to a role (needs {@code platform.roles.manage}, a proof for {@code roleId:code}). */
  @PostMapping("/{roleId}/permissions")
  @ResponseStatus(HttpStatus.CREATED)
  public ApiResponse<PlatformRoleView> addPermission(@AuthenticationPrincipal Jwt token, @PathVariable String roleId,
      @RequestBody PlatformRolePermissionRequest request,
      @RequestHeader(name = STEP_UP_HEADER, required = false) String stepUp) {
    return ApiResponse.success(rolePermissions.addPermission(token.getSubject(), roleId, request.permission(), stepUp));
  }

  @DeleteMapping("/{roleId}/permissions/{permissionCode}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  public void removePermission(@AuthenticationPrincipal Jwt token, @PathVariable String roleId,
      @PathVariable String permissionCode, @RequestHeader(name = STEP_UP_HEADER, required = false) String stepUp) {
    rolePermissions.removePermission(token.getSubject(), roleId, permissionCode, stepUp);
  }

  /** Change history, newest first; {@code page} counts from 0 as in store-api. */
  @GetMapping("/audit")
  public ApiResponse<List<PlatformRoleAuditView>> audit(@AuthenticationPrincipal Jwt token,
      @RequestParam(required = false) String roleId, @RequestParam(required = false) String userId,
      @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "50") int limit) {
    PlatformRoleAuditPage result = rolePermissions.audit(token.getSubject(), roleId, userId, page, limit);
    return ApiResponse.paginated(result.items(), new PaginationMetadata(result.total(), result.page(), result.limit(), null));
  }
}
