package com.mnd.iam.domain.rbac.dto;

import java.time.OffsetDateTime;

/**
 * One change of a platform role. {@code action} is {@code granted}, {@code revoked} (a role assignment: {@code userId}
 * set) or {@code permissionAdded}, {@code permissionRemoved} ({@code permission} set). IDs only, never names or e-mails.
 */
public record PlatformRoleAuditView(OffsetDateTime at, String action, String roleId, String roleCode, String userId,
    String permission, String actorUserId) {
}
