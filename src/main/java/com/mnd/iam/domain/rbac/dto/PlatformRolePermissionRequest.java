package com.mnd.iam.domain.rbac.dto;

/** Body of a platform-role permission grant: the catalog code to add. */
public record PlatformRolePermissionRequest(String permission) {}
