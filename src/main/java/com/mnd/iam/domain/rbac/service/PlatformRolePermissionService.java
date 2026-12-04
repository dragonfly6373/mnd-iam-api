package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.common.exception.ApiException;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.service.UserLookupContract;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.service.StepUpContract;
import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.dto.PlatformPermissionView;
import com.mnd.iam.domain.rbac.dto.PlatformRoleAuditPage;
import com.mnd.iam.domain.rbac.model.PlatformRoleAuditEntry;
import com.mnd.iam.domain.rbac.dto.PlatformRoleAuditView;
import com.mnd.iam.domain.rbac.dto.PlatformRoleView;
import com.mnd.iam.domain.rbac.model.PlatformRole;
import com.mnd.iam.domain.rbac.model.PlatformRolePermission;
import com.mnd.iam.domain.rbac.model.PlatformRolePermissionId;
import com.mnd.iam.domain.rbac.repository.PlatformRoleAssignmentRepository;
import com.mnd.iam.domain.rbac.repository.PlatformRoleAuditRepository;
import com.mnd.iam.domain.rbac.repository.PlatformRolePermissionRepository;
import com.mnd.iam.domain.rbac.repository.PlatformRoleRepository;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * {@link PlatformRolePermissionContract}.
 *
 * <p>Add and remove check, in order: {@code platform.roles.manage} (a {@code WARNING} denial); the lock on every active
 * platform role (shared with {@link PlatformRoleService}, so the last-manager guard is exact); the role exists
 * ({@code 404 roleNotFound}); the code is in the catalog ({@code 400}); the caller holds the permission itself
 * ({@code 403 permissionNotHeld}, the escalation guard); and, for a removal, the template guard and presence; only then
 * the step-up proof. An add replay changes nothing and consumes no proof.
 *
 * <p><b>Template roles (confirmed by user decision 2026-12-04).</b> The startup sync of {@code platform-admin} and
 * {@code platform-feedback-analyst} only adds missing template permissions and would silently restore one removed here,
 * so removing a template's own permission is {@code 409 templatePermission}. Anything else on a template role (an extra
 * permission granted through this route) is kept by the sync and can be removed. Roles are never created or deleted
 * through the API: the two templates (and roles inserted by operators) are the only roles.
 *
 * <p>Logging: {@code NOTICE rbac.platformRole.permissionAdded|permissionRemoved} on {@code audit.rbac.platform_role};
 * {@code INFO} for reads, replays, and rejections; never a proof. Each change also writes a history row.
 */
@Service
class PlatformRolePermissionService implements PlatformRolePermissionContract {

  static final int DEFAULT_LIMIT = 50;
  static final int MAX_LIMIT = 200;

  private static final Logger log = LoggerFactory.getLogger(PlatformRolePermissionService.class);
  private static final Logger audit = AuditLoggers.get("rbac", "platform_role");

  private final PlatformRoleRepository roles;
  private final PlatformRolePermissionRepository permissions;
  private final PlatformRoleAssignmentRepository assignments;
  private final PlatformRoleAuditRepository history;
  private final PlatformRoleAuditRecorder recorder;
  private final UserLookupContract identities;
  private final PlatformPermissionResolver resolver;
  private final DefaultPlatformRoles templates;
  private final StepUpContract stepUp;

  PlatformRolePermissionService(
      PlatformRoleRepository roles,
      PlatformRolePermissionRepository permissions,
      PlatformRoleAssignmentRepository assignments,
      PlatformRoleAuditRepository history,
      PlatformRoleAuditRecorder recorder,
      UserLookupContract identities,
      PlatformPermissionResolver resolver,
      DefaultPlatformRoles templates,
      StepUpContract stepUp) {
    this.roles = roles;
    this.permissions = permissions;
    this.assignments = assignments;
    this.history = history;
    this.recorder = recorder;
    this.identities = identities;
    this.resolver = resolver;
    this.templates = templates;
    this.stepUp = stepUp;
  }

  @Override
  @Transactional(readOnly = true)
  public List<PlatformPermissionView> catalog(String actorId) {
    log.debug("rbac.platformPermission.catalog.start");
    requireManageOrGrant(actorId);
    List<PlatformPermissionView> all = PlatformPermissionCatalog.all();
    log.info("rbac.platformPermission.catalog.listed codes={}", all.size());
    return all;
  }

  @Override
  @Transactional
  public PlatformRoleView addPermission(String actorId, String roleId, String permissionCode, String stepUpProof) {
    log.debug("rbac.platformRole.permission.add.start role={}", LogSafe.id(roleId));
    Set<PlatformPermission> held = resolver.require(actorId, PlatformPermission.PLATFORM_ROLES_MANAGE);
    roles.lockAllActive();
    PlatformRole role = activeRole(roleId);
    PlatformPermission permission = catalogEntry(permissionCode);
    requireHeld(held, permission, "Only permissions the caller holds can be added to a role");
    PlatformRolePermission row = permissions.findById(new PlatformRolePermissionId(role.getId(), permission.code())).orElse(null);
    if (row != null && row.getDeletedAt() == null) {
      log.info("rbac.platformRole.permission.add.replay role={} permission={}", role.getCode(), permission.code());
      return view(role);
    }
    stepUp.consume(actorId, StepUpAction.PLATFORM_ROLE_CHANGE, target(role, permission), stepUpProof);
    if (row == null) {
      permissions.saveAndFlush(new PlatformRolePermission(role.getId(), permission.code()));
    } else {
      row.setDeletedAt(null);
      permissions.saveAndFlush(row);
    }
    recorder.permission(PlatformRoleAuditRecorder.PERMISSION_ADDED, role.getId(), role.getCode(), permission.code(), actorId);
    audit.info("rbac.platformRole.permissionAdded roleCode={} permission={} actor={}", role.getCode(), permission.code(),
        LogSafe.id(actorId));
    return view(role);
  }

  @Override
  @Transactional
  public void removePermission(String actorId, String roleId, String permissionCode, String stepUpProof) {
    log.debug("rbac.platformRole.permission.remove.start role={}", LogSafe.id(roleId));
    Set<PlatformPermission> held = resolver.require(actorId, PlatformPermission.PLATFORM_ROLES_MANAGE);
    roles.lockAllActive();
    PlatformRole role = activeRole(roleId);
    PlatformPermission permission = catalogEntry(permissionCode);
    requireHeld(held, permission, "Only permissions the caller holds can be removed from a role");
    PlatformRolePermission row = permissions.findById(new PlatformRolePermissionId(role.getId(), permission.code()))
        .filter(existing -> existing.getDeletedAt() == null).orElse(null);
    if (row == null) {
      throw reject(404, "permissionNotOnRole", new ResourceNotFoundException("The role does not hold this permission"));
    }
    if (templates.templates().stream().anyMatch(template -> template.code().equals(role.getCode())
        && template.permissionCodes().contains(permission.code()))) {
      throw reject(409, "templatePermission", new ConflictException("A default role keeps its own permissions: "
          + "the startup sync restores them"));
    }
    stepUp.consume(actorId, StepUpAction.PLATFORM_ROLE_CHANGE, target(role, permission), stepUpProof);
    row.setDeletedAt(OffsetDateTime.now(ZoneOffset.UTC));
    permissions.saveAndFlush(row);
    if (permission == PlatformPermission.PLATFORM_ROLES_MANAGE && activeManagerCount() == 0) {
      throw reject(409, "lastManager", new ConflictException("The platform must keep at least one staff user holding "
          + PlatformPermission.PLATFORM_ROLES_MANAGE.code()));
    }
    recorder.permission(PlatformRoleAuditRecorder.PERMISSION_REMOVED, role.getId(), role.getCode(), permission.code(), actorId);
    audit.info("rbac.platformRole.permissionRemoved roleCode={} permission={} actor={}", role.getCode(), permission.code(),
        LogSafe.id(actorId));
  }

  @Override
  @Transactional(readOnly = true)
  public PlatformRoleAuditPage audit(String actorId, String roleId, String userId, int page, int limit) {
    log.debug("rbac.platformRole.audit.start");
    requireManageOrGrant(actorId);
    if (page < 0) {
      throw reject(400, "invalid", new BadRequestException("page: must not be negative"));
    }
    if (limit < 1 || limit > MAX_LIMIT) {
      throw reject(400, "invalid", new BadRequestException("limit: must be between 1 and " + MAX_LIMIT));
    }
    Page<PlatformRoleAuditEntry> found = history.search(blankToEmpty(roleId),
        blankToEmpty(userId), PageRequest.of(page, limit));
    List<PlatformRoleAuditView> items = found.getContent().stream()
        .map(entry -> new PlatformRoleAuditView(entry.getAt(), entry.getAction(), entry.getPlatformRoleId(),
            entry.getRoleCode(), entry.getUserId(), entry.getPermission(), entry.getActorUserId()))
        .toList();
    log.info("rbac.platformRole.audit.listed items={} total={}", items.size(), found.getTotalElements());
    return new PlatformRoleAuditPage(items, found.getTotalElements(), page, limit);
  }

  private void requireManageOrGrant(String actorId) {
    Set<PlatformPermission> held = resolver.permissionsOf(actorId);
    if (!held.contains(PlatformPermission.PLATFORM_ROLES_MANAGE) && !held.contains(PlatformPermission.PLATFORM_ROLES_GRANT)) {
      log.warn("rbac.platformPermission.denied actor={} required={}|{}", LogSafe.id(actorId),
          PlatformPermission.PLATFORM_ROLES_MANAGE.code(), PlatformPermission.PLATFORM_ROLES_GRANT.code());
      throw new ForbiddenException("This operation needs a platform permission the caller does not hold");
    }
  }

  private PlatformRoleView view(PlatformRole role) {
    List<String> codes = permissions.findAllById_PlatformRoleIdAndDeletedAtIsNull(role.getId()).stream()
        .map(row -> row.getId().getPermission()).sorted().toList();
    List<String> holders = assignments.findAllById_PlatformRoleIdInAndDeletedAtIsNull(List.of(role.getId())).stream()
        .map(row -> row.getId().getUserId()).sorted().toList();
    return new PlatformRoleView(role.getId(), role.getCode(), role.getName(), role.getDescription(), codes, holders);
  }

  /** Active staff identities that hold {@code platform.roles.manage}; MFA is not counted (ADR-036 D7). */
  private long activeManagerCount() {
    return roles.findHolderIds(PlatformPermission.PLATFORM_ROLES_MANAGE.code()).stream()
        .filter(identities::isActiveUser)
        .filter(identities::isActiveAuthIdentity)
        .count();
  }

  private PlatformRole activeRole(String roleId) {
    if (roleId == null || roleId.isBlank()) {
      throw reject(404, "roleNotFound", new ResourceNotFoundException("Platform role was not found"));
    }
    return roles.findByIdAndDeletedAtIsNull(roleId)
        .orElseThrow(() -> reject(404, "roleNotFound", new ResourceNotFoundException("Platform role was not found")));
  }

  private static PlatformPermission catalogEntry(String code) {
    if (code == null || code.isBlank()) {
      throw reject(400, "invalid", new BadRequestException("permission: is required"));
    }
    return PlatformPermission.fromCode(code)
        .orElseThrow(() -> reject(400, "unknownPermission", new BadRequestException("permission: is not a platform permission")));
  }

  private static void requireHeld(Set<PlatformPermission> held, PlatformPermission permission, String message) {
    if (!held.contains(permission)) {
      throw reject(403, "permissionNotHeld", new ForbiddenException(message));
    }
  }

  static String target(PlatformRole role, PlatformPermission permission) {
    return role.getId() + ":" + permission.code();
  }

  private static String blankToEmpty(String value) {
    return value == null || value.isBlank() ? "" : value.trim();
  }

  private static <E extends ApiException> E reject(int status, String reason, E exception) {
    log.info("rbac.platformRole.permission.rejected status={} reason={}", status, reason);
    return exception;
  }
}
