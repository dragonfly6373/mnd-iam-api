package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.service.UserLookupContract;
import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.dto.ResolvedPermissions;
import com.mnd.iam.domain.rbac.dto.StorePermission;
import com.mnd.iam.domain.rbac.repository.StoreRoleRepository;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** {@link PermissionResolutionContract}: one read-only store query plus the platform resolver. Logs counts only. */
@Service
class PermissionResolutionService implements PermissionResolutionContract {

  private static final Logger log = LoggerFactory.getLogger(PermissionResolutionService.class);

  private final StoreRoleRepository roles;
  private final UserLookupContract users;
  private final PlatformPermissionResolver platform;

  PermissionResolutionService(StoreRoleRepository roles, UserLookupContract users, PlatformPermissionResolver platform) {
    this.roles = roles;
    this.users = users;
    this.platform = platform;
  }

  @Override
  @Transactional(readOnly = true)
  public ResolvedPermissions resolve(String authIdentityId) {
    log.debug("rbac.permissions.resolve.start identity={}", LogSafe.id(authIdentityId));
    if (authIdentityId == null || authIdentityId.isBlank()) {
      log.debug("rbac.permissions.resolved stores=0 platform=0 reason=blankId");
      return new ResolvedPermissions(authIdentityId, Map.of(), List.of());
    }
    Map<String, Set<String>> byStore = new TreeMap<>();
    if (!users.hasDeletedUserProfile(authIdentityId)) {
      for (StoreRoleRepository.StorePermissionRow row : roles.findStorePermissionsHeld(authIdentityId)) {
        // A stored code outside the catalog is ignored here; the startup verifier refuses to start with one.
        if (StorePermission.fromCode(row.getPermission()).isPresent()) {
          byStore.computeIfAbsent(row.getStoreId(), key -> new TreeSet<>()).add(row.getPermission());
        }
      }
    }
    Map<String, List<String>> stores = new TreeMap<>();
    byStore.forEach((store, codes) -> stores.put(store, List.copyOf(codes)));
    List<String> platformCodes = platform.permissionsOf(authIdentityId).stream()
        .map(PlatformPermission::code).sorted().toList();
    log.info("rbac.permissions.resolved identity={} stores={} platform={}", LogSafe.id(authIdentityId), stores.size(),
        platformCodes.size());
    return new ResolvedPermissions(authIdentityId, stores, platformCodes);
  }
}
