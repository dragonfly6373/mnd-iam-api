package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.common.logging.SeverityMarkers;
import com.mnd.iam.domain.identity.service.UserLookupContract;
import com.mnd.iam.domain.mfa.service.MfaStatusContract;
import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.model.PlatformRole;
import com.mnd.iam.domain.rbac.model.PlatformRoleAssignment;
import com.mnd.iam.domain.rbac.model.PlatformRoleAssignmentId;
import com.mnd.iam.domain.rbac.model.PlatformRolePermission;
import com.mnd.iam.domain.rbac.model.PlatformRolePermissionId;
import com.mnd.iam.domain.rbac.repository.PlatformRoleAssignmentRepository;
import com.mnd.iam.domain.rbac.repository.PlatformRolePermissionRepository;
import com.mnd.iam.domain.rbac.repository.PlatformRoleRepository;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Platform RBAC at startup (store-api ADR-036 D4, D5, {@code PlatformRbacStartupVerifier}), in one transaction:
 * <ol>
 *   <li>validates the default templates and every stored permission code against {@link PlatformPermission}, and
 *       the {@code iam.rbac.bootstrap.platform-admins} entries (each must be an active staff identity). Any
 *       problem is one {@code ERROR} line, then {@code CRITICAL rbac.platform.startup.failed}, and startup stops;
 *   <li>creates each missing default role and adds each template permission its role lacks, never removing one
 *       ({@code NOTICE rbac.platformRole.templateSynced});
 *   <li>grants {@code platform-admin} once to each bootstrap identity ({@code NOTICE rbac.platformRole.granted
 *       actor=bootstrap}) and warns when it has no enabled MFA factor, because the role does nothing until it has one.
 * </ol>
 * confirmed by user decision 2026-12-03: the bootstrap property is ported because a fresh {@code iam_db} otherwise has
 * no platform manager; the E07-T02 data copy would carry the assignments instead.
 */
@Component
class PlatformRbacStartupVerifier implements SmartInitializingSingleton {

  static final String BOOTSTRAP_PROPERTY = "iam.rbac.bootstrap.platform-admins";
  static final String BOOTSTRAP_ACTOR = "bootstrap";

  private static final Logger log = LoggerFactory.getLogger(PlatformRbacStartupVerifier.class);
  private static final Logger audit = AuditLoggers.get("rbac", "platform_role");

  private final Environment environment;
  private final DefaultPlatformRoles defaults;
  private final PlatformRoleRepository roles;
  private final PlatformRolePermissionRepository permissions;
  private final PlatformRoleAssignmentRepository assignments;
  private final UserLookupContract identities;
  private final MfaStatusContract mfa;
  private final TransactionTemplate transaction;

  PlatformRbacStartupVerifier(
      Environment environment,
      DefaultPlatformRoles defaults,
      PlatformRoleRepository roles,
      PlatformRolePermissionRepository permissions,
      PlatformRoleAssignmentRepository assignments,
      UserLookupContract identities,
      MfaStatusContract mfa,
      PlatformTransactionManager transactionManager) {
    this.environment = environment;
    this.defaults = defaults;
    this.roles = roles;
    this.permissions = permissions;
    this.assignments = assignments;
    this.identities = identities;
    this.mfa = mfa;
    this.transaction = new TransactionTemplate(transactionManager);
  }

  @Override
  public void afterSingletonsInstantiated() {
    verifyAndSync();
  }

  void verifyAndSync() {
    transaction.executeWithoutResult(status -> {
      log.debug("rbac.platform.startup.start");
      List<String> problems = new ArrayList<>();
      problems.addAll(unknownTemplatePermissions());
      problems.addAll(unknownStoredPermissions());
      List<String> admins = new ArrayList<>();
      problems.addAll(bootstrapEntries(admins));
      if (!problems.isEmpty()) {
        problems.forEach(problem -> log.error("rbac.platform.startup.problem detail=\"{}\"", problem));
        // Startup stops: platform role management is down for everyone (CONTEXT §1, CRITICAL).
        log.error(SeverityMarkers.CRITICAL,
            "rbac.platform.startup.failed problems={} reason=invalidConfiguration action=fixAndRestart",
            problems.size());
        throw new IllegalStateException("Platform RBAC configuration is invalid: " + String.join("; ", problems));
      }
      defaults.templates().forEach(this::syncTemplate);
      int granted = 0;
      for (String admin : admins) {
        granted += grantAdmin(admin) ? 1 : 0;
      }
      log.info("rbac.platform.startup.verified roles={} bootstrapEntries={} granted={}",
          defaults.templates().size(), admins.size(), granted);
    });
  }

  private List<String> unknownTemplatePermissions() {
    List<String> problems = new ArrayList<>();
    for (DefaultPlatformRoleTemplate template : defaults.templates()) {
      template.permissionCodes().stream()
          .filter(code -> PlatformPermission.fromCode(code).isEmpty())
          .sorted()
          .forEach(code -> problems.add("default platform role template '" + template.code()
              + "' references unknown permission '" + LogSafe.id(code) + "' in " + DefaultPlatformRoles.class.getName()));
    }
    return problems;
  }

  private List<String> unknownStoredPermissions() {
    Set<String> catalog = Arrays.stream(PlatformPermission.values()).map(PlatformPermission::code)
        .collect(Collectors.toSet());
    List<String> problems = new ArrayList<>();
    for (PlatformRolePermission row : permissions.findAllByDeletedAtIsNullAndId_PermissionNotIn(catalog)) {
      problems.add("stored permission '" + LogSafe.id(row.getId().getPermission()) + "' of platform role '"
          + LogSafe.id(row.getId().getPlatformRoleId()) + "' in table platform_role_permission is not in the "
          + "platform permission catalog; rewrite it with a forward migration");
    }
    return problems;
  }

  private List<String> bootstrapEntries(List<String> accepted) {
    String raw = environment.getProperty(BOOTSTRAP_PROPERTY, "");
    if (raw.isBlank()) {
      return List.of();
    }
    List<String> problems = new ArrayList<>();
    Set<String> seen = new LinkedHashSet<>();
    for (String token : raw.split(",", -1)) {
      String identityId = token.trim();
      if (identityId.isEmpty() || identityId.contains(":")) {
        problems.add("malformed " + BOOTSTRAP_PROPERTY + " entry; expected a comma-separated list of auth identity ids");
      } else if (!identities.isActiveAuthIdentity(identityId)) {
        problems.add(BOOTSTRAP_PROPERTY + " entry '" + LogSafe.id(identityId) + "' names an unknown or deleted identity");
      } else if (!identities.isActiveUser(identityId)) {
        problems.add(BOOTSTRAP_PROPERTY + " entry '" + LogSafe.id(identityId)
            + "' names an identity without an active staff user profile");
      } else if (seen.add(identityId)) {
        accepted.add(identityId);
      }
    }
    return problems;
  }

  /** Creates the role if missing and adds the template permissions it lacks. */
  private void syncTemplate(DefaultPlatformRoleTemplate template) {
    PlatformRole role = roles.findByCodeAndDeletedAtIsNull(template.code()).orElse(null);
    boolean created = role == null;
    if (created) {
      role = roles.saveAndFlush(new PlatformRole(UUID.randomUUID().toString(), template.code(), template.name(), null));
    }
    Set<String> added = new TreeSet<>();
    for (String code : template.permissionCodes()) {
      PlatformRolePermission row = permissions.findById(new PlatformRolePermissionId(role.getId(), code)).orElse(null);
      if (row == null) {
        permissions.save(new PlatformRolePermission(role.getId(), code));
        added.add(code);
      } else if (row.getDeletedAt() != null) {
        row.setDeletedAt(null);
        permissions.save(row);
        added.add(code);
      }
    }
    permissions.flush();
    if (created || !added.isEmpty()) {
      audit.info("rbac.platformRole.templateSynced roleCode={} created={} added={}", template.code(), created, added);
    } else {
      log.debug("rbac.platform.template.unchanged roleCode={}", template.code());
    }
  }

  /** Grants {@code platform-admin} once; a replay changes nothing and writes no audit line. */
  private boolean grantAdmin(String identityId) {
    PlatformRole admin = roles.findByCodeAndDeletedAtIsNull(DefaultPlatformRoles.ADMIN)
        .orElseThrow(() -> new IllegalStateException("platform-admin was not created"));
    PlatformRoleAssignment existing = assignments
        .findById(new PlatformRoleAssignmentId(identityId, admin.getId())).orElse(null);
    boolean granted = false;
    if (existing == null) {
      assignments.saveAndFlush(new PlatformRoleAssignment(identityId, admin.getId(), BOOTSTRAP_ACTOR));
      granted = true;
    } else if (existing.getDeletedAt() != null) {
      existing.setDeletedAt(null);
      existing.setCreatedBy(BOOTSTRAP_ACTOR);
      assignments.saveAndFlush(existing);
      granted = true;
    }
    if (granted) {
      audit.info("rbac.platformRole.granted roleCode={} user={} actor={} source={}", DefaultPlatformRoles.ADMIN,
          LogSafe.id(identityId), BOOTSTRAP_ACTOR, BOOTSTRAP_PROPERTY);
    } else {
      log.debug("rbac.platform.bootstrap.replay user={}", LogSafe.id(identityId));
    }
    if (!mfa.hasEnabledFactor(identityId)) {
      log.warn("rbac.platformRole.inactive user={} reason=noMfa", LogSafe.id(identityId));
    }
    return granted;
  }
}
