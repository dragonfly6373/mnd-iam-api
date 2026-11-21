package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.rbac.dto.StorePermission;
import com.mnd.iam.domain.rbac.repository.StoreRoleRepository;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Reads one user's current permissions in one store from active roles, permissions, and grants
 * (store-api {@code StorePermissionResolver}). Internal to {@code rbac}; the public multi-store
 * resolution is E02-T03.
 */
@Component
class StorePermissionResolver {

  private static final Logger log = LoggerFactory.getLogger(StorePermissionResolver.class);

  private final StoreRoleRepository roles;

  StorePermissionResolver(StoreRoleRepository roles) {
    this.roles = roles;
  }

  @Transactional(readOnly = true)
  Set<StorePermission> permissionsOf(String userId, String storeId) {
    Set<StorePermission> held = EnumSet.noneOf(StorePermission.class);
    if (userId == null || userId.isBlank() || storeId == null || storeId.isBlank()) {
      log.debug("rbac.storePermission.resolved count=0 reason=blankId");
      return held;
    }
    for (String code : roles.findPermissionCodesHeld(userId, storeId)) {
      StorePermission.fromCode(code).ifPresent(held::add);
    }
    log.debug("rbac.storePermission.resolved store={} count={}", LogSafe.id(storeId), held.size());
    return held;
  }

  /**
   * The actor's permissions in the store, or {@code 403} unless it holds at least one of
   * {@code anyOf}. Callers run this before they look up the target role or user.
   */
  @Transactional(readOnly = true)
  Set<StorePermission> requireAny(String actorId, String storeId, StorePermission... anyOf) {
    Set<StorePermission> held = permissionsOf(actorId, storeId);
    for (StorePermission permission : anyOf) {
      if (held.contains(permission)) {
        return held;
      }
    }
    log.info("rbac.storePermission.denied store={} actor={} required={}", LogSafe.id(storeId),
        LogSafe.id(actorId), Arrays.stream(anyOf).map(StorePermission::code).toList());
    throw new ForbiddenException("This operation needs a store permission the caller does not hold");
  }
}
