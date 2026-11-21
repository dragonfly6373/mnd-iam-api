package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.common.logging.SeverityMarkers;
import com.mnd.iam.domain.rbac.dto.StorePermission;
import com.mnd.iam.domain.rbac.model.StoreRolePermission;
import com.mnd.iam.domain.rbac.repository.StoreRolePermissionRepository;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.stereotype.Component;

/**
 * Verifies the store role configuration before the web server starts (store-api ADR-028 §3.7,
 * {@code StoreRbacStartupVerifier}). Each problem is logged at {@code ERROR} with the offending
 * value and its source, then one {@code CRITICAL} {@code rbac.startup.failed} line, and startup
 * fails.
 *
 * <p>Checked: default templates that name an unknown permission, and stored
 * {@code store_role_permission} codes that are not in the catalog. Not ported (E02-T01 OD2-B,
 * F21): the {@code iam.rbac.bootstrap.store-owners} bootstrap, replaced by store-api's provisioning
 * calls and the E07-T02 data copy, and the checks of store-api's own legacy properties.
 */
@Component
class StoreRbacStartupVerifier implements SmartInitializingSingleton {

  private static final Logger log = LoggerFactory.getLogger(StoreRbacStartupVerifier.class);

  private final DefaultStoreRoles defaults;
  private final StoreRolePermissionRepository permissions;

  StoreRbacStartupVerifier(DefaultStoreRoles defaults, StoreRolePermissionRepository permissions) {
    this.defaults = defaults;
    this.permissions = permissions;
  }

  @Override
  public void afterSingletonsInstantiated() {
    verify();
  }

  /** Logs and fails on any problem; logs {@code rbac.startup.verified} at {@code INFO} otherwise. */
  void verify() {
    log.debug("rbac.startup.verify.start");
    List<String> problems = new ArrayList<>();
    problems.addAll(unknownTemplatePermissions());
    problems.addAll(unknownStoredPermissions());
    if (!problems.isEmpty()) {
      problems.forEach(problem -> log.error("rbac.startup.problem detail=\"{}\"", problem));
      // Startup stops: store role management is down for everyone (CONTEXT §1, CRITICAL).
      log.error(SeverityMarkers.CRITICAL,
          "rbac.startup.failed problems={} reason=invalidConfiguration action=fixAndRestart", problems.size());
      throw new IllegalStateException("Store RBAC configuration is invalid: " + String.join("; ", problems));
    }
    log.info("rbac.startup.verified templates={}", defaults.templates().size());
  }

  private List<String> unknownTemplatePermissions() {
    List<String> problems = new ArrayList<>();
    for (DefaultStoreRoleTemplate template : defaults.templates()) {
      template.permissionCodes().stream()
          .filter(code -> StorePermission.fromCode(code).isEmpty())
          .sorted()
          .forEach(code -> problems.add("default role template '" + template.code()
              + "' references unknown permission '" + LogSafe.id(code) + "' in " + DefaultStoreRoles.class.getName()));
    }
    return problems;
  }

  private List<String> unknownStoredPermissions() {
    Set<String> catalog = Arrays.stream(StorePermission.values()).map(StorePermission::code).collect(Collectors.toSet());
    List<String> problems = new ArrayList<>();
    for (StoreRolePermission row : permissions.findAllByDeletedAtIsNullAndId_PermissionNotIn(catalog)) {
      problems.add("stored permission '" + LogSafe.id(row.getId().getPermission()) + "' of store role '"
          + LogSafe.id(row.getId().getStoreRoleId()) + "' in table store_role_permission is not in the "
          + "permission catalog; rewrite it with a forward migration");
    }
    return problems;
  }
}
