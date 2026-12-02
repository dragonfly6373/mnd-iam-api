package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.service.UserLookupContract;
import com.mnd.iam.domain.mfa.service.MfaStatusContract;
import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.repository.PlatformRoleRepository;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * A staff identity's effective platform permissions (store-api ADR-036 D6, D8, {@code PlatformPermissionResolver}).
 * Internal to {@code rbac}; the public resolution is E02-T03. Nothing is effective for an identity that is not
 * an active staff user, and only when it holds a role does a second check look for an enabled MFA factor:
 * without one, nothing is effective.
 */
@Component
class PlatformPermissionResolver {

  private static final Logger log = LoggerFactory.getLogger(PlatformPermissionResolver.class);

  private final PlatformRoleRepository roles;
  private final UserLookupContract users;
  private final MfaStatusContract mfa;

  PlatformPermissionResolver(PlatformRoleRepository roles, UserLookupContract users, MfaStatusContract mfa) {
    this.roles = roles;
    this.users = users;
    this.mfa = mfa;
  }

  @Transactional(readOnly = true)
  Set<PlatformPermission> permissionsOf(String authIdentityId) {
    Set<PlatformPermission> held = EnumSet.noneOf(PlatformPermission.class);
    if (authIdentityId == null || authIdentityId.isBlank() || !users.isActiveUser(authIdentityId)) {
      log.debug("rbac.platformPermission.resolved count=0 reason=notStaff");
      return held;
    }
    List<String> codes = roles.findPermissionCodesHeld(authIdentityId);
    if (codes.isEmpty()) {
      log.debug("rbac.platformPermission.resolved count=0 reason=noRole");
      return held;
    }
    if (!mfa.hasEnabledFactor(authIdentityId)) {
      log.debug("rbac.platformPermission.resolved count=0 reason=noMfa");
      return held;
    }
    codes.forEach(code -> PlatformPermission.fromCode(code).ifPresent(held::add));
    log.debug("rbac.platformPermission.resolved identity={} count={}", LogSafe.id(authIdentityId), held.size());
    return held;
  }

  /** The actor's effective permissions, or {@code 403} (logged at {@code WARNING}) without {@code required}. */
  @Transactional(readOnly = true)
  Set<PlatformPermission> require(String actorId, PlatformPermission required) {
    Set<PlatformPermission> held = permissionsOf(actorId);
    if (!held.contains(required)) {
      log.warn("rbac.platformPermission.denied actor={} required={}", LogSafe.id(actorId), required.code());
      throw new ForbiddenException("This operation needs a platform permission the caller does not hold");
    }
    return held;
  }
}
