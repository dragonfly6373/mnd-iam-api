package com.mnd.iam.domain.rbac.dto;

import java.util.List;

/** A page of {@link PlatformRoleAuditView}, newest first; {@code page} counts from 0 as in store-api. */
public record PlatformRoleAuditPage(List<PlatformRoleAuditView> items, long total, int page, int limit) {
}
