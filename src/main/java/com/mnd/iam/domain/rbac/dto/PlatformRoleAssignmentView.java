package com.mnd.iam.domain.rbac.dto;

/** A platform role held by a staff user. */
public record PlatformRoleAssignmentView(String roleId, String roleCode, String userId) {
}
