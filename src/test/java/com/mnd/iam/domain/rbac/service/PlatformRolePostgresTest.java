package com.mnd.iam.domain.rbac.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;

import com.mnd.iam.common.exception.ApiException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.service.StepUpContract;
import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.dto.PlatformRoleAssignmentView;
import com.mnd.iam.domain.rbac.dto.PlatformRoleView;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** E02-T02: platform roles, permission resolution, template sync, and bootstrap on PostgreSQL. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE,
    properties = "spring.datasource.hikari.maximum-pool-size=6")
@Import(PostgresTestConfiguration.class)
class PlatformRolePostgresTest {

  private static final String AUDIT = "audit.rbac.platform_role";
  private static final String SERVICE = PlatformRoleService.class.getName();
  private static final String RESOLVER = PlatformPermissionResolver.class.getName();
  private static final String VERIFIER = PlatformRbacStartupVerifier.class.getName();

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired PlatformRoleContract platformRoles;
  @Autowired PlatformPermissionResolver resolver;
  @Autowired PlatformRbacStartupVerifier verifier;
  @Autowired ConfigurableEnvironment environment;
  @Autowired JdbcTemplate jdbc;
  @MockitoBean StepUpContract stepUp;

  private final List<String> users = new ArrayList<>();
  private final List<String> customRoles = new ArrayList<>();

  @BeforeEach
  void freshMock() {
    reset(stepUp);
  }

  @AfterEach
  void cleanUp() {
    // The last-manager guard counts every active holder, so a leftover would change other tests.
    for (String user : users) {
      jdbc.update("DELETE FROM platform_role_assignment WHERE user_id = ?", user);
    }
    for (String role : customRoles) {
      jdbc.update("DELETE FROM platform_role_assignment WHERE platform_role_id = ?", role);
      jdbc.update("DELETE FROM platform_role_permission WHERE platform_role_id = ?", role);
      jdbc.update("DELETE FROM platform_role WHERE id = ?", role);
    }
    jdbc.update("DELETE FROM platform_role_assignment WHERE created_by = 'bootstrap' AND user_id = ANY (?)",
        (Object) users.toArray(new String[0]));
  }

  // ----- fixtures -----

  private String identity() {
    String id = "ident_" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_identity (id) VALUES (?)", id);
    users.add(id);
    return id;
  }

  private String staff() {
    String id = identity();
    jdbc.update("INSERT INTO \"user\" (id, email) VALUES (?, ?)", id, id + "@example.test");
    return id;
  }

  private String staffWithMfa() {
    String id = staff();
    jdbc.update("INSERT INTO auth_mfa_factor (id, auth_identity_id, provider, status) VALUES (?, ?, 'totp', 'enabled')",
        "mfa_" + UUID.randomUUID(), id);
    return id;
  }

  private String role(PlatformPermission... permissions) {
    String id = "prole_" + UUID.randomUUID();
    jdbc.update("INSERT INTO platform_role (id, code, name) VALUES (?, ?, 'Test')", id, "test-" + id);
    for (PlatformPermission permission : permissions) {
      jdbc.update("INSERT INTO platform_role_permission (platform_role_id, permission) VALUES (?, ?)", id, permission.code());
    }
    customRoles.add(id);
    return id;
  }

  private void hold(String user, String role) {
    jdbc.update("INSERT INTO platform_role_assignment (user_id, platform_role_id, created_by) VALUES (?, ?, 'test')", user, role);
  }

  /** An MFA-enabled staff user holding a custom role with the given permissions. */
  private String actorWith(PlatformPermission... permissions) {
    String user = staffWithMfa();
    hold(user, role(permissions));
    return user;
  }

  private boolean holds(String user, String role) {
    return jdbc.queryForObject("SELECT count(*) FROM platform_role_assignment WHERE user_id = ? AND platform_role_id = ? "
        + "AND deleted_at IS NULL", Long.class, user, role) > 0;
  }

  private static int statusOf(Throwable thrown) {
    return ((ApiException) thrown).getStatus().value();
  }

  // ----- startup sync -----

  @Test
  void defaultRolesExistWithTheirTemplatePermissions() {
    Map<String, Set<String>> stored = new java.util.HashMap<>();
    jdbc.queryForList("SELECT r.code, p.permission FROM platform_role r JOIN platform_role_permission p "
        + "ON p.platform_role_id = r.id AND p.deleted_at IS NULL WHERE r.deleted_at IS NULL AND r.code IN (?, ?)",
        DefaultPlatformRoles.ADMIN, DefaultPlatformRoles.FEEDBACK_ANALYST)
        .forEach(row -> stored.computeIfAbsent((String) row.get("code"), key -> new java.util.HashSet<>())
            .add((String) row.get("permission")));
    for (DefaultPlatformRoleTemplate template : new DefaultPlatformRoles().templates()) {
      assertThat(stored.get(template.code())).containsExactlyInAnyOrderElementsOf(template.permissionCodes());
    }
  }

  @Test
  void templateSyncRestoresAMissingTemplatePermissionAndIsOtherwiseIdempotent() {
    String analyst = jdbc.queryForObject("SELECT id FROM platform_role WHERE code = ? AND deleted_at IS NULL",
        String.class, DefaultPlatformRoles.FEEDBACK_ANALYST);
    String code = PlatformPermission.PLATFORM_FEEDBACK_IDEAS_MANAGE.code();
    jdbc.update("UPDATE platform_role_permission SET deleted_at = now() WHERE platform_role_id = ? AND permission = ?",
        analyst, code);
    verifier.verifyAndSync();
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.platformRole.templateSynced roleCode=platform-feedback-analyst created=false added=[" + code + "]");
    assertThat(jdbc.queryForObject("SELECT count(*) FROM platform_role_permission WHERE platform_role_id = ? "
        + "AND permission = ? AND deleted_at IS NULL", Long.class, analyst, code)).isEqualTo(1);

    verifier.verifyAndSync();
    logs.assertLogged(Severity.INFO, VERIFIER, "rbac.platform.startup.verified roles=2 bootstrapEntries=0 granted=0");
    assertThat(logs.events().stream().filter(e -> e.getFormattedMessage().startsWith("rbac.platformRole.templateSynced")))
        .hasSize(1);
  }

  @Test
  void startupFailsOnAStoredUnknownPermission() {
    String role = role();
    jdbc.update("INSERT INTO platform_role_permission (platform_role_id, permission) VALUES (?, 'platform.legacy')", role);
    assertThatThrownBy(verifier::verifyAndSync).isInstanceOf(IllegalStateException.class).hasMessageContaining("platform.legacy");
    logs.assertLogged(Severity.ERROR, VERIFIER, "rbac.platform.startup.problem detail=\"stored permission 'platform.legacy'");
    logs.assertLogged(Severity.CRITICAL, VERIFIER, "rbac.platform.startup.failed problems=1 reason=invalidConfiguration");
  }

  @Test
  void bootstrapGrantsPlatformAdminOnceAndWarnsWithoutMfa() {
    String admin = staff();
    withBootstrap(admin, () -> {
      verifier.verifyAndSync();
      logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.platformRole.granted roleCode=platform-admin");
      logs.assertLogged(Severity.WARNING, VERIFIER, "rbac.platformRole.inactive");
      logs.assertLogged(Severity.INFO, VERIFIER, "rbac.platform.startup.verified roles=2 bootstrapEntries=1 granted=1");
      assertThat(resolver.permissionsOf(admin)).isEmpty();

      verifier.verifyAndSync();
      logs.assertLogged(Severity.INFO, VERIFIER, "rbac.platform.startup.verified roles=2 bootstrapEntries=1 granted=0");
    });
    jdbc.update("INSERT INTO auth_mfa_factor (id, auth_identity_id, provider, status) VALUES (?, ?, 'totp', 'enabled')",
        "mfa_" + UUID.randomUUID(), admin);
    assertThat(resolver.permissionsOf(admin)).containsExactlyInAnyOrder(PlatformPermission.values());
  }

  @Test
  void bootstrapRejectsUnknownAndNonStaffEntries() {
    String notStaff = identity();
    for (String entry : List.of("ident_" + UUID.randomUUID(), notStaff, "bad:entry")) {
      withBootstrap(entry, () -> assertThatThrownBy(verifier::verifyAndSync).isInstanceOf(IllegalStateException.class));
    }
    logs.assertLogged(Severity.CRITICAL, VERIFIER, "rbac.platform.startup.failed problems=1 reason=invalidConfiguration");
    assertThat(jdbc.queryForObject("SELECT count(*) FROM platform_role_assignment WHERE user_id = ?", Long.class, notStaff))
        .isZero();
  }

  private void withBootstrap(String value, Runnable action) {
    environment.getPropertySources().addFirst(
        new MapPropertySource("test-bootstrap", Map.of(PlatformRbacStartupVerifier.BOOTSTRAP_PROPERTY, value)));
    try {
      action.run();
    } finally {
      environment.getPropertySources().remove("test-bootstrap");
    }
  }

  // ----- resolution -----

  @Test
  void permissionsAreEffectiveOnlyForActiveStaffWithMfaAndActiveRows() {
    String role = role(PlatformPermission.PLATFORM_CATALOG_READ, PlatformPermission.PLATFORM_ROLES_GRANT);
    String withMfa = staffWithMfa();
    hold(withMfa, role);
    assertThat(resolver.permissionsOf(withMfa)).containsExactlyInAnyOrder(
        PlatformPermission.PLATFORM_CATALOG_READ, PlatformPermission.PLATFORM_ROLES_GRANT);

    String noMfa = staff();
    hold(noMfa, role);
    assertThat(resolver.permissionsOf(noMfa)).isEmpty();

    String customer = identity();
    jdbc.update("INSERT INTO auth_mfa_factor (id, auth_identity_id, provider, status) VALUES (?, ?, 'totp', 'enabled')",
        "mfa_" + UUID.randomUUID(), customer);
    hold(customer, role);
    assertThat(resolver.permissionsOf(customer)).as("no staff user row").isEmpty();

    String pendingFactor = staff();
    jdbc.update("INSERT INTO auth_mfa_factor (id, auth_identity_id, provider, status) VALUES (?, ?, 'totp', 'pending')",
        "mfa_" + UUID.randomUUID(), pendingFactor);
    hold(pendingFactor, role);
    assertThat(resolver.permissionsOf(pendingFactor)).isEmpty();

    jdbc.update("UPDATE platform_role_assignment SET deleted_at = now() WHERE user_id = ?", withMfa);
    assertThat(resolver.permissionsOf(withMfa)).as("revoked grant").isEmpty();
    assertThat(resolver.permissionsOf(" ")).isEmpty();
    assertThat(resolver.permissionsOf(null)).isEmpty();
  }

  @Test
  void deletedRolesAndPermissionsAreNotEffective() {
    String role = role(PlatformPermission.PLATFORM_CATALOG_READ);
    String user = staffWithMfa();
    hold(user, role);
    jdbc.update("UPDATE platform_role_permission SET deleted_at = now() WHERE platform_role_id = ?", role);
    assertThat(resolver.permissionsOf(user)).isEmpty();
    jdbc.update("UPDATE platform_role_permission SET deleted_at = NULL WHERE platform_role_id = ?", role);
    jdbc.update("UPDATE platform_role SET deleted_at = now() WHERE id = ?", role);
    assertThat(resolver.permissionsOf(user)).isEmpty();
  }

  // ----- list -----

  @Test
  void listNeedsPlatformRolesGrantAndShowsIdsOnly() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT);
    List<PlatformRoleView> views = platformRoles.list(actor);
    assertThat(views).extracting(PlatformRoleView::code).contains(DefaultPlatformRoles.ADMIN, DefaultPlatformRoles.FEEDBACK_ANALYST);
    PlatformRoleView mine = views.stream().filter(view -> view.holderUserIds().contains(actor)).findFirst().orElseThrow();
    assertThat(mine.permissions()).containsExactly(PlatformPermission.PLATFORM_ROLES_GRANT.code());
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.platformRole.listed roles=");

    String analyst = actorWith(PlatformPermission.PLATFORM_FEEDBACK_IDEAS_MANAGE);
    assertThatThrownBy(() -> platformRoles.list(analyst)).isInstanceOf(ForbiddenException.class);
    logs.assertLogged(Severity.WARNING, RESOLVER, "rbac.platformPermission.denied");
    assertThatThrownBy(() -> platformRoles.list(null)).isInstanceOf(ForbiddenException.class);
  }

  // ----- grant -----

  @Test
  void grantNeedsAStepUpProofBoundToTheRoleAndUser() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT, PlatformPermission.PLATFORM_CATALOG_READ);
    String role = role(PlatformPermission.PLATFORM_CATALOG_READ);
    String target = staff();

    PlatformRoleAssignmentView view = platformRoles.grant(actor, role, target, "proof-abc");

    assertThat(view.roleId()).isEqualTo(role);
    assertThat(view.userId()).isEqualTo(target);
    assertThat(holds(target, role)).isTrue();
    verify(stepUp).consume(actor, StepUpAction.PLATFORM_ROLE_CHANGE, role + ":" + target, "proof-abc");
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.platformRole.granted roleCode=test-" + role);
    logs.assertNotContains("proof-abc");
    assertThat(jdbc.queryForObject("SELECT created_by FROM platform_role_assignment WHERE user_id = ? AND platform_role_id = ?",
        String.class, target, role)).isEqualTo("identity:" + actor);
  }

  @Test
  void aRefusedProofLeavesNothingChanged() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT);
    String role = role(PlatformPermission.PLATFORM_ROLES_GRANT);
    String target = staff();
    org.mockito.Mockito.doThrow(new ForbiddenException("step-up")).when(stepUp)
        .consume(any(), any(), any(), any());

    assertThatThrownBy(() -> platformRoles.grant(actor, role, target, "bad")).isInstanceOf(ForbiddenException.class);
    assertThat(holds(target, role)).isFalse();
  }

  @Test
  void grantReplayChangesNothingAndConsumesNoProof() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT);
    String role = role(PlatformPermission.PLATFORM_ROLES_GRANT);
    String target = staff();
    platformRoles.grant(actor, role, target, "p1");
    reset(stepUp);

    PlatformRoleAssignmentView replay = platformRoles.grant(actor, role, target, null);

    assertThat(replay.userId()).isEqualTo(target);
    verify(stepUp, never()).consume(any(), any(), any(), any());
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.platformRole.grant.replay");
  }

  @Test
  void aRevokedGrantIsRestoredByAGrant() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT, PlatformPermission.PLATFORM_ROLES_MANAGE,
        PlatformPermission.PLATFORM_CATALOG_READ);
    String role = role(PlatformPermission.PLATFORM_CATALOG_READ);
    String target = staff();
    platformRoles.grant(actor, role, target, "p1");
    platformRoles.revoke(actor, role, target, "p2");
    assertThat(holds(target, role)).isFalse();
    platformRoles.grant(actor, role, target, "p3");
    assertThat(holds(target, role)).isTrue();
  }

  @Test
  void aCallerCannotGrantMoreThanItHolds() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT);
    String bigRole = role(PlatformPermission.PLATFORM_ROLES_GRANT, PlatformPermission.PLATFORM_PRICING_MANAGE);
    String target = staff();
    assertThatThrownBy(() -> platformRoles.grant(actor, bigRole, target, "p")).isInstanceOf(ForbiddenException.class);
    assertThat(holds(target, bigRole)).isFalse();
    verify(stepUp, never()).consume(any(), any(), any(), any());
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.platformRole.rejected status=403 reason=permissionNotHeld");
  }

  @Test
  void grantChecksTheCallerBeforeTheTarget() {
    String nobody = staffWithMfa();
    String role = role(PlatformPermission.PLATFORM_CATALOG_READ);
    assertThatThrownBy(() -> platformRoles.grant(nobody, role, "ident_missing", "p")).isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> platformRoles.grant(nobody, "role_missing", "ident_missing", "p")).isInstanceOf(ForbiddenException.class);
  }

  @Test
  void grantRejectsMissingRolesAndNonStaffTargets() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT);
    String role = role();
    assertThatThrownBy(() -> platformRoles.grant(actor, "role_missing", staff(), "p"))
        .isInstanceOf(ResourceNotFoundException.class);
    assertThatThrownBy(() -> platformRoles.grant(actor, null, staff(), "p")).isInstanceOf(ResourceNotFoundException.class);
    assertThatThrownBy(() -> platformRoles.grant(actor, role, identity(), "p")).as("no staff row")
        .isInstanceOf(ResourceNotFoundException.class);
    String deleted = staff();
    jdbc.update("UPDATE auth_identity SET deleted_at = now() WHERE id = ?", deleted);
    assertThatThrownBy(() -> platformRoles.grant(actor, role, deleted, "p")).isInstanceOf(ResourceNotFoundException.class);
    assertThatThrownBy(() -> platformRoles.grant(actor, role, "ident_missing", "p")).isInstanceOf(ResourceNotFoundException.class);
    assertThatThrownBy(() -> platformRoles.grant(actor, role, " ", "p")).satisfies(thrown -> assertThat(statusOf(thrown)).isEqualTo(400));
    verify(stepUp, never()).consume(any(), any(), any(), any());
  }

  // ----- revoke -----

  @Test
  void revokeNeedsAHeldGrantAndAProof() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT, PlatformPermission.PLATFORM_ROLES_MANAGE,
        PlatformPermission.PLATFORM_CATALOG_READ);
    String role = role(PlatformPermission.PLATFORM_CATALOG_READ);
    String target = staff();
    assertThatThrownBy(() -> platformRoles.revoke(actor, role, target, "p")).isInstanceOf(ResourceNotFoundException.class);
    verify(stepUp, never()).consume(any(), any(), any(), any());

    hold(target, role);
    platformRoles.revoke(actor, role, target, "proof-xyz");

    assertThat(holds(target, role)).isFalse();
    verify(stepUp).consume(actor, StepUpAction.PLATFORM_ROLE_CHANGE, role + ":" + target, "proof-xyz");
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.platformRole.revoked roleCode=test-" + role);
  }

  @Test
  void theLastPlatformManagerCannotBeRevoked() {
    String manager = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT);
    String managerRole = role(PlatformPermission.PLATFORM_ROLES_GRANT, PlatformPermission.PLATFORM_ROLES_MANAGE);
    hold(manager, managerRole);
    assertThatThrownBy(() -> platformRoles.revoke(manager, managerRole, manager, "p")).isInstanceOf(ConflictException.class);
    assertThat(holds(manager, managerRole)).as("rolled back").isTrue();
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.platformRole.rejected status=409 reason=lastManager");
  }

  @Test
  void aManagerWithoutAnActiveStaffProfileDoesNotCountAsAManager() {
    String managerRole = role(PlatformPermission.PLATFORM_ROLES_GRANT, PlatformPermission.PLATFORM_ROLES_MANAGE);
    String actor = staffWithMfa();
    hold(actor, managerRole);
    String other = staff();
    hold(other, managerRole);
    jdbc.update("UPDATE \"user\" SET deleted_at = now() WHERE id = ?", other);
    assertThatThrownBy(() -> platformRoles.revoke(actor, managerRole, actor, "p")).isInstanceOf(ConflictException.class);
    assertThat(holds(actor, managerRole)).isTrue();
  }

  @Test
  void twoManagersRevokingEachOtherAtOnceLeaveOne() throws Exception {
    String managerRole = role(PlatformPermission.PLATFORM_ROLES_GRANT, PlatformPermission.PLATFORM_ROLES_MANAGE);
    String a = staffWithMfa();
    String b = staffWithMfa();
    hold(a, managerRole);
    hold(b, managerRole);
    CountDownLatch go = new CountDownLatch(1);
    ExecutorService pool = Executors.newFixedThreadPool(2);
    try {
      List<Future<Boolean>> results = List.of(
          pool.submit(revokeAfter(go, a, managerRole, b)),
          pool.submit(revokeAfter(go, b, managerRole, a)));
      go.countDown();
      long succeeded = 0;
      for (Future<Boolean> result : results) {
        succeeded += result.get(30, TimeUnit.SECONDS) ? 1 : 0;
      }
      assertThat(succeeded).isEqualTo(1);
      assertThat(holds(a, managerRole) ^ holds(b, managerRole)).isTrue();
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  void theManagerWhoLostTheRoleFirstIsRefusedAndTheWinnerStays() {
    String managerRole = role(PlatformPermission.PLATFORM_ROLES_GRANT, PlatformPermission.PLATFORM_ROLES_MANAGE);
    String a = staffWithMfa();
    String b = staffWithMfa();
    hold(a, managerRole);
    hold(b, managerRole);
    platformRoles.revoke(a, managerRole, b, "p");
    assertThatThrownBy(() -> platformRoles.revoke(b, managerRole, a, "p")).isInstanceOf(ForbiddenException.class);
    assertThat(holds(a, managerRole)).isTrue();
    assertThat(holds(b, managerRole)).isFalse();
  }

  private Callable<Boolean> revokeAfter(CountDownLatch go, String actor, String role, String target) {
    return () -> {
      go.await();
      try {
        platformRoles.revoke(actor, role, target, "p");
        return true;
      } catch (ConflictException | ForbiddenException refused) {
        // The loser is refused either by the last-manager rule (409) or, when the winner already
        // committed, because its own manager role is gone (403). Both keep one manager.
        return false;
      }
    };
  }

  @Test
  void noCallEverLogsAnIdentityEmail() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT);
    platformRoles.list(actor);
    logs.assertNotContains("@example.test");
    assertThatCode(() -> verifier.verifyAndSync()).doesNotThrowAnyException();
  }
}
