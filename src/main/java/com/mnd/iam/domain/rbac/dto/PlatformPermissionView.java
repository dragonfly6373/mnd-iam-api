package com.mnd.iam.domain.rbac.dto;

/** One entry of the platform permission catalog: the code and a one-line description. */
public record PlatformPermissionView(String code, String description) {
}
