package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.service.UserLookupContract;
import com.mnd.iam.domain.rbac.dto.StoreDirectoryChange;
import com.mnd.iam.domain.rbac.dto.StoreDirectoryPushResponse;
import com.mnd.iam.domain.rbac.dto.StorePermission;
import com.mnd.iam.domain.rbac.dto.StoreRoleProvisioningResult;
import com.mnd.iam.domain.rbac.dto.StoreStatus;
import com.mnd.iam.domain.rbac.model.StoreRole;
import com.mnd.iam.domain.rbac.model.StoreRolePermission;
import com.mnd.iam.domain.rbac.model.UserRbacRole;
import com.mnd.iam.domain.rbac.model.UserRbacRoleId;
import com.mnd.iam.domain.rbac.repository.StoreDirectoryRepository;
import com.mnd.iam.domain.rbac.repository.StoreRolePermissionRepository;
import com.mnd.iam.domain.rbac.repository.StoreRoleRepository;
import com.mnd.iam.domain.rbac.repository.UserRbacRoleRepository;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * {@link StoreRoleProvisioningContract}: store-api {@code StoreRoleProvisioningService}, plus the
 * store-directory registration of ADR-003 D6 (E02-T01 OD1-A).
 *
 * <p>Provisionings of one store are serialized by a lock on its {@code store_directory} row.
 */
@Service
class StoreRoleProvisioningService implements StoreRoleProvisioningContract {

  private static final Logger log = LoggerFactory.getLogger(StoreRoleProvisioningService.class);
  private static final Logger audit = AuditLoggers.get("rbac", "store_role");

  private final StoreDirectoryContract directoryChanges;
  private final StoreDirectoryRepository directory;
  private final UserLookupContract identities;
  private final StoreRoleRepository roles;
  private final StoreRolePermissionRepository permissions;
  private final UserRbacRoleRepository assignments;
  private final DefaultStoreRoles defaults;

  StoreRoleProvisioningService(
      StoreDirectoryContract directoryChanges,
      StoreDirectoryRepository directory,
      UserLookupContract identities,
      StoreRoleRepository roles,
      StoreRolePermissionRepository permissions,
      UserRbacRoleRepository assignments,
      DefaultStoreRoles defaults) {
    this.directoryChanges = directoryChanges;
    this.directory = directory;
    this.identities = identities;
    this.roles = roles;
    this.permissions = permissions;
    this.assignments = assignments;
    this.defaults = defaults;
  }

  @Override
  @Transactional
  public StoreDirectoryPushResponse push(
      String storeId, StoreStatus status, OffsetDateTime changedAt, String ownerAuthIdentityId) {
    StoreDirectoryChange change = directoryChanges.applyChange(storeId, status, changedAt);
    if (ownerAuthIdentityId == null || ownerAuthIdentityId.isBlank()) {
      return StoreDirectoryPushResponse.of(change, null);
    }
    boolean active = status == StoreStatus.ACTIVE
        && directory.lockStatus(storeId).map(StoreStatus.ACTIVE.code()::equals).orElse(false);
    if (!active) {
      log.info("rbac.storeRole.push.ownerIgnored store={} status={}", LogSafe.id(storeId), status.code());
      return StoreDirectoryPushResponse.of(change, null);
    }
    return StoreDirectoryPushResponse.of(change, provision(storeId, ownerAuthIdentityId));
  }

  @Override
  @Transactional
  public StoreRoleProvisioningResult provisionDefaultRoles(
      String storeId, String ownerAuthIdentityId, OffsetDateTime storeChangedAt) {
    log.debug("rbac.storeRole.provision.start store={} owner={}", LogSafe.id(storeId),
        LogSafe.id(ownerAuthIdentityId));
    // ADR-003 D6: the request that provisions a store also registers it (400 for invalid input).
    directoryChanges.applyChange(storeId, StoreStatus.ACTIVE, storeChangedAt);
    return provision(storeId, ownerAuthIdentityId);
  }

  private StoreRoleProvisioningResult provision(String storeId, String ownerAuthIdentityId) {
    // A newer deactivation wins over this registration (D3): then the store is not provisioned.
    boolean active = directory.lockStatus(storeId).map(StoreStatus.ACTIVE.code()::equals).orElse(false);
    if (!active) {
      throw notFound("storeNotActive", "Store was not found");
    }
    if (!identities.isActiveAuthIdentity(ownerAuthIdentityId)) {
      throw notFound("identityNotFound", "Identity was not found");
    }
    roles.lockActiveByStoreId(storeId);

    List<String> created = new ArrayList<>();
    StoreRole owner = null;
    for (DefaultStoreRoleTemplate template : defaults.templates()) {
      StoreRole role = roles.findByStoreIdAndCodeAndDeletedAtIsNull(storeId, template.code()).orElse(null);
      if (role == null) {
        role = createRole(storeId, template, ownerAuthIdentityId);
        created.add(template.code());
      }
      if (DefaultStoreRoles.OWNER.equals(template.code())) {
        owner = role;
      }
    }

    boolean ownerGranted = false;
    if (owner != null && roles.countActiveHolders(storeId, StorePermission.STORE_ROLES_MANAGE.code()) == 0) {
      grant(ownerAuthIdentityId, owner.getId());
      ownerGranted = true;
      audit.info("rbac.storeRole.granted store={} role={} roleCode={} user={} actor=provisioning",
          LogSafe.id(storeId), owner.getId(), owner.getCode(), LogSafe.id(ownerAuthIdentityId));
    }
    log.info("rbac.storeRole.provisioned store={} owner={} createdRoles={} ownerGranted={}",
        LogSafe.id(storeId), LogSafe.id(ownerAuthIdentityId), created, ownerGranted);
    return new StoreRoleProvisioningResult(storeId, ownerAuthIdentityId, created, ownerGranted);
  }

  private StoreRole createRole(String storeId, DefaultStoreRoleTemplate template, String createdBy) {
    StoreRole role = new StoreRole(UUID.randomUUID().toString(), storeId, template.code(), template.name(),
        null, createdBy);
    roles.saveAndFlush(role);
    List<String> codes = template.permissionCodes().stream().sorted().toList();
    codes.forEach(code -> permissions.save(new StoreRolePermission(role.getId(), code)));
    permissions.flush();
    audit.info("rbac.storeRole.created store={} role={} roleCode={} permissions={} actor=provisioning",
        LogSafe.id(storeId), role.getId(), role.getCode(), codes);
    return role;
  }

  private void grant(String userId, String roleId) {
    UserRbacRole assignment = assignments.findById(new UserRbacRoleId(userId, roleId))
        .orElseGet(() -> new UserRbacRole(userId, roleId, UUID.randomUUID().toString()));
    assignment.setDeletedAt(null);
    assignments.saveAndFlush(assignment);
  }

  private static ResourceNotFoundException notFound(String reason, String message) {
    log.info("rbac.storeRole.provision.rejected status=404 reason={}", reason);
    return new ResourceNotFoundException(message);
  }
}
