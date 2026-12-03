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
import com.mnd.iam.domain.rbac.dto.PlatformRoleAssignmentView;
import com.mnd.iam.domain.rbac.dto.PlatformRoleView;
import com.mnd.iam.domain.rbac.model.PlatformRole;
import com.mnd.iam.domain.rbac.model.PlatformRoleAssignment;
import com.mnd.iam.domain.rbac.model.PlatformRoleAssignmentId;
import com.mnd.iam.domain.rbac.model.PlatformRolePermission;
import com.mnd.iam.domain.rbac.repository.PlatformRoleAssignmentRepository;
import com.mnd.iam.domain.rbac.repository.PlatformRolePermissionRepository;
import com.mnd.iam.domain.rbac.repository.PlatformRoleRepository;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * {@link PlatformRoleContract}: store-api {@code PlatformRoleService} (ADR-036 D6, D7, D9).
 *
 * <p>Grant and revoke check, in order: {@code platform.roles.grant} (a {@code WARNING} denial); the lock on every
 * active platform role, which serializes changes so the last-manager guard is exact; the role exists; the role's
 * permissions are a subset of the actor's; the target is an active staff identity; and only then the step-up proof,
 * so nothing about the proof leaks to a non-holder. A grant replay changes nothing and consumes no proof. A revoke
 * that would leave no active staff holder of {@code platform.roles.manage} is {@code 409}, and the rollback also
 * restores the proof. Changes take effect on the next request, because permissions are resolved per request.
 *
 * <p>Logging: {@code NOTICE rbac.platformRole.granted|revoked} on {@code audit.rbac.platform_role}; {@code INFO} for
 * the list, replays, and rejections; never a proof.
 */
@Service
class PlatformRoleService implements PlatformRoleContract {

  private static final Logger log = LoggerFactory.getLogger(PlatformRoleService.class);
  private static final Logger audit = AuditLoggers.get("rbac", "platform_role");

  private final PlatformRoleRepository roles;
  private final PlatformRolePermissionRepository permissions;
  private final PlatformRoleAssignmentRepository assignments;
  private final UserLookupContract identities;
  private final PlatformPermissionResolver resolver;
  private final StepUpContract stepUp;
  private final PlatformRoleAuditRecorder recorder;

  PlatformRoleService(
      PlatformRoleRepository roles,
      PlatformRolePermissionRepository permissions,
      PlatformRoleAssignmentRepository assignments,
      UserLookupContract identities,
      PlatformPermissionResolver resolver,
      StepUpContract stepUp,
      PlatformRoleAuditRecorder recorder) {
    this.recorder = recorder;
    this.roles = roles;
    this.permissions = permissions;
    this.assignments = assignments;
    this.identities = identities;
    this.resolver = resolver;
    this.stepUp = stepUp;
  }

  @Override
  @Transactional(readOnly = true)
  public List<PlatformRoleView> list(String actorId) {
    log.debug("rbac.platformRole.list.start");
    resolver.require(actorId, PlatformPermission.PLATFORM_ROLES_GRANT);
    List<PlatformRole> active = roles.findAllByDeletedAtIsNullOrderByCodeAsc();
    List<String> ids = active.stream().map(PlatformRole::getId).toList();
    Map<String, List<String>> codes = new HashMap<>();
    Map<String, List<String>> holders = new HashMap<>();
    if (!ids.isEmpty()) {
      permissions.findAllById_PlatformRoleIdInAndDeletedAtIsNull(ids).forEach(row -> codes
          .computeIfAbsent(row.getId().getPlatformRoleId(), key -> new ArrayList<>()).add(row.getId().getPermission()));
      assignments.findAllById_PlatformRoleIdInAndDeletedAtIsNull(ids).forEach(row -> holders
          .computeIfAbsent(row.getId().getPlatformRoleId(), key -> new ArrayList<>()).add(row.getId().getUserId()));
    }
    List<PlatformRoleView> views = active.stream()
        .map(role -> new PlatformRoleView(role.getId(), role.getCode(), role.getName(), role.getDescription(),
            codes.getOrDefault(role.getId(), List.of()).stream().sorted().toList(),
            holders.getOrDefault(role.getId(), List.of()).stream().sorted().toList()))
        .toList();
    log.info("rbac.platformRole.listed roles={}", views.size());
    return views;
  }

  @Override
  @Transactional
  public PlatformRoleAssignmentView grant(String actorId, String roleId, String userId, String stepUpProof) {
    log.debug("rbac.platformRole.grant.start role={} user={}", LogSafe.id(roleId), LogSafe.id(userId));
    Set<PlatformPermission> held = resolver.require(actorId, PlatformPermission.PLATFORM_ROLES_GRANT);
    roles.lockAllActive();
    PlatformRole role = activeRole(roleId);
    requireSubset(role, held, "Only roles whose permissions the caller holds can be granted");
    if (userId == null || userId.isBlank()) {
      throw reject(400, "invalid", new BadRequestException("userId: is required"));
    }
    requireStaff(userId);
    PlatformRoleAssignmentId id = new PlatformRoleAssignmentId(userId, role.getId());
    PlatformRoleAssignment existing = assignments.findById(id).orElse(null);
    if (existing != null && existing.getDeletedAt() == null) {
      log.info("rbac.platformRole.grant.replay role={} user={}", role.getCode(), LogSafe.id(userId));
      return new PlatformRoleAssignmentView(role.getId(), role.getCode(), userId);
    }
    stepUp.consume(actorId, StepUpAction.PLATFORM_ROLE_CHANGE, target(role, userId), stepUpProof);
    String by = createdBy(actorId);
    if (existing == null) {
      existing = new PlatformRoleAssignment(userId, role.getId(), by);
    } else {
      existing.setDeletedAt(null);
      existing.setCreatedBy(by);
    }
    assignments.saveAndFlush(existing);
    recorder.assignment(PlatformRoleAuditRecorder.GRANTED, role.getId(), role.getCode(), userId, actorId);
    audit.info("rbac.platformRole.granted roleCode={} user={} actor={}", role.getCode(), LogSafe.id(userId),
        LogSafe.id(actorId));
    return new PlatformRoleAssignmentView(role.getId(), role.getCode(), userId);
  }

  @Override
  @Transactional
  public void revoke(String actorId, String roleId, String userId, String stepUpProof) {
    log.debug("rbac.platformRole.revoke.start role={} user={}", LogSafe.id(roleId), LogSafe.id(userId));
    Set<PlatformPermission> held = resolver.require(actorId, PlatformPermission.PLATFORM_ROLES_GRANT);
    roles.lockAllActive();
    PlatformRole role = activeRole(roleId);
    requireSubset(role, held, "Only roles whose permissions the caller holds can be revoked");
    PlatformRoleAssignment grant = userId == null ? null
        : assignments.findById(new PlatformRoleAssignmentId(userId, role.getId()))
            .filter(existing -> existing.getDeletedAt() == null).orElse(null);
    if (grant == null) {
      throw reject(404, "notHeld", new ResourceNotFoundException("The user does not hold this platform role"));
    }
    stepUp.consume(actorId, StepUpAction.PLATFORM_ROLE_CHANGE, target(role, userId), stepUpProof);
    grant.setDeletedAt(OffsetDateTime.now(ZoneOffset.UTC));
    assignments.saveAndFlush(grant);
    if (activeManagerCount() == 0) {
      throw reject(409, "lastManager", new ConflictException("The platform must keep at least one staff user holding "
          + PlatformPermission.PLATFORM_ROLES_MANAGE.code()));
    }
    recorder.assignment(PlatformRoleAuditRecorder.REVOKED, role.getId(), role.getCode(), userId, actorId);
    audit.info("rbac.platformRole.revoked roleCode={} user={} actor={}", role.getCode(), LogSafe.id(userId),
        LogSafe.id(actorId));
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

  private void requireSubset(PlatformRole role, Set<PlatformPermission> held, String message) {
    Set<PlatformPermission> roleHas = EnumSet.noneOf(PlatformPermission.class);
    for (PlatformRolePermission row : permissions.findAllById_PlatformRoleIdAndDeletedAtIsNull(role.getId())) {
      PlatformPermission.fromCode(row.getId().getPermission()).ifPresent(roleHas::add);
    }
    if (!held.containsAll(roleHas)) {
      throw reject(403, "permissionNotHeld", new ForbiddenException(message));
    }
  }

  /** An active auth identity with an active staff {@code user} row. */
  private void requireStaff(String userId) {
    if (!identities.isActiveAuthIdentity(userId) || !identities.isActiveUser(userId)) {
      throw reject(404, "userNotFound", new ResourceNotFoundException("Staff user was not found"));
    }
  }

  static String target(PlatformRole role, String userId) {
    return role.getId() + ":" + userId;
  }

  static String createdBy(String actorId) {
    return "identity:" + actorId;
  }

  private static <E extends ApiException> E reject(int status, String reason, E exception) {
    log.info("rbac.platformRole.rejected status={} reason={}", status, reason);
    return exception;
  }
}
