package com.mnd.iam.domain.rbac.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.domain.rbac.dto.PlatformPermissionView;
import com.mnd.iam.domain.rbac.service.PlatformRolePermissionContract;
import java.util.List;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** The platform permission catalog for the role editor's pick list (admin TASK-032 slice c). */
@RestController
@RequestMapping("/system/iam/platform-permissions")
public class PlatformPermissionController {

  private final PlatformRolePermissionContract rolePermissions;

  PlatformPermissionController(PlatformRolePermissionContract rolePermissions) {
    this.rolePermissions = rolePermissions;
  }

  @GetMapping
  public ApiResponse<List<PlatformPermissionView>> catalog(@AuthenticationPrincipal Jwt token) {
    return ApiResponse.success(rolePermissions.catalog(token.getSubject()));
  }
}
