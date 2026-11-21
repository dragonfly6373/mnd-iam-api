package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.service.UserLookupContract;
import com.mnd.iam.domain.rbac.dto.StorePermission;
import com.mnd.iam.domain.rbac.dto.StoreRoleCreateRequest;
import com.mnd.iam.domain.rbac.dto.StoreRoleGrantView;
import com.mnd.iam.domain.rbac.dto.StoreRoleUpdateRequest;
import com.mnd.iam.domain.rbac.dto.StoreRoleView;
import com.mnd.iam.domain.rbac.model.StoreRole;
import com.mnd.iam.domain.rbac.model.StoreRolePermission;
import com.mnd.iam.domain.rbac.model.StoreRolePermissionId;
import com.mnd.iam.domain.rbac.model.UserRbacRole;
import com.mnd.iam.domain.rbac.model.UserRbacRoleId;
import com.mnd.iam.domain.rbac.repository.StoreRolePermissionRepository;
import com.mnd.iam.domain.rbac.repository.StoreRoleRepository;
import com.mnd.iam.domain.rbac.repository.UserRbacRoleRepository;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * {@link StoreRoleContract}: store-api {@code StoreRoleService} with its escalation guards and
 * last-owner protection (ADR-028 §3.6).
 *
 * <p>Every change first locks the store's active roles, then checks the actor, so concurrent
 * changes in one store are serialized and the last-owner re-count is consistent.
 */
@Service
class StoreRoleService implements StoreRoleContract {

  private static final Logger log = LoggerFactory.getLogger(StoreRoleService.class);
  private static final Logger audit = AuditLoggers.get("rbac", "store_role");

  private static final StorePermission MANAGE = StorePermission.STORE_ROLES_MANAGE;
  private static final StorePermission GRANT = StorePermission.STORE_ROLES_GRANT;

  /** Field rules of store-api's request DTOs ({@code @Pattern}, {@code @Size}). */
  static final Pattern ROLE_CODE = Pattern.compile("[a-z0-9][a-z0-9._-]{0,63}");
  static final int MAX_NAME_LENGTH = 255;
  static final int MAX_DESCRIPTION_LENGTH = 1000;

  private final StoreRoleRepository roles;
  private final StoreRolePermissionRepository permissions;
  private final UserRbacRoleRepository assignments;
  private final UserLookupContract identities;
  private final StorePermissionResolver resolver;

  StoreRoleService(
      StoreRoleRepository roles,
      StoreRolePermissionRepository permissions,
      UserRbacRoleRepository assignments,
      UserLookupContract identities,
      StorePermissionResolver resolver) {
    this.roles = roles;
    this.permissions = permissions;
    this.assignments = assignments;
    this.identities = identities;
    this.resolver = resolver;
  }

  @Override
  @Transactional(readOnly = true)
  public List<StoreRoleView> listRoles(String actorId, String storeId) {
    log.debug("rbac.storeRole.list.start store={}", LogSafe.id(storeId));
    resolver.requireAny(actorId, storeId, MANAGE, GRANT);
    List<StoreRole> storeRoles = roles.findAllByStoreIdAndDeletedAtIsNull(storeId);
    Map<String, List<String>> codes = permissionCodes(storeRoles.stream().map(StoreRole::getId).toList());
    List<StoreRoleView> result = storeRoles.stream()
        .sorted(Comparator.comparing(StoreRole::getCode))
        .map(role -> view(role, codes.getOrDefault(role.getId(), List.of())))
        .toList();
    log.info("rbac.storeRole.listed store={} count={}", LogSafe.id(storeId), result.size());
    return result;
  }

  @Override
  @Transactional
  public StoreRoleView createRole(String actorId, String storeId, StoreRoleCreateRequest request) {
    log.debug("rbac.storeRole.create.start store={}", LogSafe.id(storeId));
    roles.lockActiveByStoreId(storeId);
    Set<StorePermission> held = resolver.requireAny(actorId, storeId, MANAGE);
    if (request == null) {
      throw badRequest("missingBody", "A request body is required");
    }
    String code = request.code() == null ? "" : request.code();
    if (!ROLE_CODE.matcher(code).matches()) {
      throw badRequest("invalidCode", "code: must match " + ROLE_CODE.pattern());
    }
    String name = requireName(request.name());
    String description = requireDescription(request.description());
    Set<StorePermission> requested = parse(request.permissions());
    requireSubset(requested, held, "A role may include only permissions the caller holds");
    if (roles.findByStoreIdAndCodeAndDeletedAtIsNull(storeId, code).isPresent()) {
      throw conflict("duplicateCode", "A role with this code already exists in the store");
    }
    StoreRole role = new StoreRole(UUID.randomUUID().toString(), storeId, code, name, description, actorId);
    try {
      roles.saveAndFlush(role);
    } catch (DataIntegrityViolationException duplicate) {
      throw conflict("duplicateCode", "A role with this code already exists in the store");
    }
    requested.forEach(permission -> permissions.save(new StoreRolePermission(role.getId(), permission.code())));
    permissions.flush();
    audit.info("rbac.storeRole.created store={} role={} roleCode={} permissions={} actor={}",
        LogSafe.id(storeId), role.getId(), role.getCode(), codes(requested), LogSafe.id(actorId));
    return view(role, codes(requested));
  }

  @Override
  @Transactional
  public StoreRoleView updateRole(String actorId, String storeId, String roleId, StoreRoleUpdateRequest request) {
    log.debug("rbac.storeRole.update.start store={} role={}", LogSafe.id(storeId), LogSafe.id(roleId));
    roles.lockActiveByStoreId(storeId);
    Set<StorePermission> held = resolver.requireAny(actorId, storeId, MANAGE);
    if (request == null) {
      throw badRequest("missingBody", "A request body is required");
    }
    String name = requireName(request.name());
    String description = requireDescription(request.description());
    Set<StorePermission> requested = parse(request.permissions());
    requireSubset(requested, held, "A role may include only permissions the caller holds");
    StoreRole role = roleInStore(storeId, roleId);

    OffsetDateTime now = now();
    Set<String> wanted = requested.stream().map(StorePermission::code).collect(Collectors.toSet());
    List<StoreRolePermission> current = permissions.findAllById_StoreRoleIdAndDeletedAtIsNull(role.getId());
    Set<String> kept = current.stream().map(row -> row.getId().getPermission()).collect(Collectors.toSet());
    for (StoreRolePermission row : current) {
      if (!wanted.contains(row.getId().getPermission())) {
        row.setDeletedAt(now);
      }
    }
    for (String permissionCode : wanted) {
      if (!kept.contains(permissionCode)) {
        StoreRolePermission row = permissions.findById(new StoreRolePermissionId(role.getId(), permissionCode))
            .orElseGet(() -> new StoreRolePermission(role.getId(), permissionCode));
        row.setDeletedAt(null);
        permissions.save(row);
      }
    }
    role.setName(name);
    role.setDescription(description);
    roles.save(role);
    permissions.flush();
    requireStoreKeepsManager(storeId);
    audit.info("rbac.storeRole.updated store={} role={} roleCode={} permissions={} actor={}",
        LogSafe.id(storeId), role.getId(), role.getCode(), codes(requested), LogSafe.id(actorId));
    return view(role, codes(requested));
  }

  @Override
  @Transactional
  public void deleteRole(String actorId, String storeId, String roleId) {
    log.debug("rbac.storeRole.delete.start store={} role={}", LogSafe.id(storeId), LogSafe.id(roleId));
    roles.lockActiveByStoreId(storeId);
    resolver.requireAny(actorId, storeId, MANAGE);
    StoreRole role = roleInStore(storeId, roleId);
    OffsetDateTime now = now();
    List<UserRbacRole> grants = assignments.findAllById_RbacRoleIdAndDeletedAtIsNull(role.getId());
    grants.forEach(grant -> grant.setDeletedAt(now));
    assignments.saveAll(grants);
    List<StoreRolePermission> rows = permissions.findAllById_StoreRoleIdAndDeletedAtIsNull(role.getId());
    rows.forEach(row -> row.setDeletedAt(now));
    permissions.saveAll(rows);
    role.setDeletedAt(now);
    roles.saveAndFlush(role);
    requireStoreKeepsManager(storeId);
    audit.info("rbac.storeRole.deleted store={} role={} roleCode={} revokedGrants={} actor={}",
        LogSafe.id(storeId), role.getId(), role.getCode(), grants.size(), LogSafe.id(actorId));
  }

  @Override
  @Transactional
  public StoreRoleGrantView grantRole(String actorId, String storeId, String roleId, String userId) {
    log.debug("rbac.storeRole.grant.start store={} role={}", LogSafe.id(storeId), LogSafe.id(roleId));
    roles.lockActiveByStoreId(storeId);
    Set<StorePermission> held = resolver.requireAny(actorId, storeId, GRANT);
    StoreRole role = roleInStore(storeId, roleId);
    requireSubset(rolePermissions(role), held, "Only roles whose permissions the caller holds can be granted");
    if (!identities.isActiveAuthIdentity(userId)) {
      throw notFound("userNotFound", "User was not found");
    }
    UserRbacRole existing = assignments.findById(new UserRbacRoleId(userId, role.getId())).orElse(null);
    if (existing != null && existing.getDeletedAt() == null) {
      log.info("rbac.storeRole.grant.replay store={} role={} user={}", LogSafe.id(storeId), role.getId(),
          LogSafe.id(userId));
      return new StoreRoleGrantView(storeId, role.getId(), userId);
    }
    UserRbacRole grant = existing != null ? existing : new UserRbacRole(userId, role.getId(), UUID.randomUUID().toString());
    grant.setDeletedAt(null);
    assignments.saveAndFlush(grant);
    audit.info("rbac.storeRole.granted store={} role={} roleCode={} user={} actor={}",
        LogSafe.id(storeId), role.getId(), role.getCode(), LogSafe.id(userId), LogSafe.id(actorId));
    return new StoreRoleGrantView(storeId, role.getId(), userId);
  }

  @Override
  @Transactional
  public void revokeRole(String actorId, String storeId, String roleId, String userId) {
    log.debug("rbac.storeRole.revoke.start store={} role={}", LogSafe.id(storeId), LogSafe.id(roleId));
    roles.lockActiveByStoreId(storeId);
    Set<StorePermission> held = resolver.requireAny(actorId, storeId, GRANT);
    StoreRole role = roleInStore(storeId, roleId);
    requireSubset(rolePermissions(role), held, "Only roles whose permissions the caller holds can be revoked");
    UserRbacRole grant = (userId == null ? null : assignments.findById(new UserRbacRoleId(userId, role.getId()))
        .filter(existing -> existing.getDeletedAt() == null).orElse(null));
    if (grant == null) {
      throw notFound("grantNotFound", "The user does not hold this role");
    }
    grant.setDeletedAt(now());
    assignments.saveAndFlush(grant);
    requireStoreKeepsManager(storeId);
    audit.info("rbac.storeRole.revoked store={} role={} roleCode={} user={} actor={}",
        LogSafe.id(storeId), role.getId(), role.getCode(), LogSafe.id(userId), LogSafe.id(actorId));
  }

  private void requireStoreKeepsManager(String storeId) {
    if (roles.countActiveHolders(storeId, MANAGE.code()) == 0) {
      throw conflict("lastManager", "The store must keep at least one user holding " + MANAGE.code());
    }
  }

  private StoreRole roleInStore(String storeId, String roleId) {
    return (roleId == null ? java.util.Optional.<StoreRole>empty() : roles.findByIdAndDeletedAtIsNull(roleId))
        .filter(role -> role.getStoreId().equals(storeId))
        .orElseThrow(() -> notFound("roleNotInStore", "Role was not found in this store"));
  }

  private Set<StorePermission> rolePermissions(StoreRole role) {
    Set<StorePermission> result = EnumSet.noneOf(StorePermission.class);
    for (StoreRolePermission row : permissions.findAllById_StoreRoleIdAndDeletedAtIsNull(role.getId())) {
      StorePermission.fromCode(row.getId().getPermission()).ifPresent(result::add);
    }
    return result;
  }

  private Map<String, List<String>> permissionCodes(List<String> roleIds) {
    if (roleIds.isEmpty()) {
      return Map.of();
    }
    return permissions.findAllById_StoreRoleIdInAndDeletedAtIsNull(roleIds).stream()
        .collect(Collectors.groupingBy(
            row -> row.getId().getStoreRoleId(),
            Collectors.mapping(row -> row.getId().getPermission(),
                Collectors.collectingAndThen(Collectors.toList(), list -> list.stream().sorted().toList()))));
  }

  static Set<StorePermission> parse(List<String> codes) {
    if (codes == null) {
      throw badRequest("missingPermissions", "permissions: is required");
    }
    Set<StorePermission> parsed = EnumSet.noneOf(StorePermission.class);
    for (String code : codes) {
      if (code == null || code.isBlank()) {
        throw badRequest("blankPermission", "permissions: must not contain blank codes");
      }
      String trimmed = code.trim();
      parsed.add(StorePermission.fromCode(trimmed)
          .orElseThrow(() -> badRequest("unknownPermission", "Unknown permission: " + LogSafe.id(trimmed))));
    }
    return parsed;
  }

  static void requireSubset(Set<StorePermission> requested, Set<StorePermission> held, String message) {
    if (!held.containsAll(requested)) {
      log.info("rbac.storeRole.rejected status=403 reason=permissionNotHeld");
      throw new ForbiddenException(message);
    }
  }

  private static String requireName(String name) {
    if (name == null || name.isBlank() || name.trim().length() > MAX_NAME_LENGTH) {
      throw badRequest("invalidName", "name: must be 1 to " + MAX_NAME_LENGTH + " characters");
    }
    return name.trim();
  }

  private static String requireDescription(String description) {
    if (description != null && description.length() > MAX_DESCRIPTION_LENGTH) {
      throw badRequest("invalidDescription", "description: must be at most " + MAX_DESCRIPTION_LENGTH + " characters");
    }
    return description;
  }

  private static List<String> codes(Set<StorePermission> permissions) {
    return permissions.stream().map(StorePermission::code).sorted().toList();
  }

  private static StoreRoleView view(StoreRole role, List<String> permissionCodes) {
    return new StoreRoleView(role.getId(), role.getStoreId(), role.getCode(), role.getName(),
        role.getDescription(), permissionCodes);
  }

  private static OffsetDateTime now() {
    return OffsetDateTime.now(ZoneOffset.UTC);
  }

  private static BadRequestException badRequest(String reason, String message) {
    log.info("rbac.storeRole.rejected status=400 reason={}", reason);
    return new BadRequestException(message);
  }

  private static ResourceNotFoundException notFound(String reason, String message) {
    log.info("rbac.storeRole.rejected status=404 reason={}", reason);
    return new ResourceNotFoundException(message);
  }

  private static ConflictException conflict(String reason, String message) {
    log.info("rbac.storeRole.rejected status=409 reason={}", reason);
    return new ConflictException(message);
  }
}
