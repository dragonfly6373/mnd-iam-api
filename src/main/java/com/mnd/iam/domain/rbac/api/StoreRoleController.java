package com.mnd.iam.domain.rbac.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.domain.rbac.dto.StoreRoleCreateRequest;
import com.mnd.iam.domain.rbac.dto.StoreRoleGrantView;
import com.mnd.iam.domain.rbac.dto.StoreRoleUpdateRequest;
import com.mnd.iam.domain.rbac.dto.StoreRoleView;
import com.mnd.iam.domain.rbac.service.StoreRoleContract;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Role and grant routes of one store (store-api SAD §10; E02-T01 routes). A person's access token only (chain 3);
 * permission and escalation checks are the service's, which takes the caller's identity id from the token subject.
 */
@RestController
@RequestMapping("/iam/stores/{storeId}/roles")
public class StoreRoleController {

  private final StoreRoleContract roles;

  StoreRoleController(StoreRoleContract roles) {
    this.roles = roles;
  }

  @GetMapping
  public ApiResponse<List<StoreRoleView>> list(@AuthenticationPrincipal Jwt token, @PathVariable String storeId) {
    return ApiResponse.success(roles.listRoles(token.getSubject(), storeId));
  }

  @PostMapping
  @ResponseStatus(HttpStatus.CREATED)
  public ApiResponse<StoreRoleView> create(@AuthenticationPrincipal Jwt token, @PathVariable String storeId,
      @RequestBody StoreRoleCreateRequest request) {
    return ApiResponse.success(roles.createRole(token.getSubject(), storeId, request));
  }

  @PutMapping("/{roleId}")
  public ApiResponse<StoreRoleView> update(@AuthenticationPrincipal Jwt token, @PathVariable String storeId,
      @PathVariable String roleId, @RequestBody StoreRoleUpdateRequest request) {
    return ApiResponse.success(roles.updateRole(token.getSubject(), storeId, roleId, request));
  }

  @DeleteMapping("/{roleId}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  public void delete(@AuthenticationPrincipal Jwt token, @PathVariable String storeId, @PathVariable String roleId) {
    roles.deleteRole(token.getSubject(), storeId, roleId);
  }

  @PutMapping("/{roleId}/users/{userId}")
  public ApiResponse<StoreRoleGrantView> grant(@AuthenticationPrincipal Jwt token, @PathVariable String storeId,
      @PathVariable String roleId, @PathVariable String userId) {
    return ApiResponse.success(roles.grantRole(token.getSubject(), storeId, roleId, userId));
  }

  @DeleteMapping("/{roleId}/users/{userId}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  public void revoke(@AuthenticationPrincipal Jwt token, @PathVariable String storeId, @PathVariable String roleId,
      @PathVariable String userId) {
    roles.revokeRole(token.getSubject(), storeId, roleId, userId);
  }
}
