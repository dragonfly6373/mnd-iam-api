package com.mnd.iam.domain.rbac.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.service.StepUpContract;
import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.dto.PlatformRoleAuditPage;
import com.mnd.iam.domain.rbac.dto.PlatformRoleView;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/** E02-T07: permissions of platform roles, the catalog read, and the change history on PostgreSQL. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE,
    properties = "spring.datasource.hikari.maximum-pool-size=6")
@Import(PostgresTestConfiguration.class)
class PlatformRolePermissionPostgresTest {

  private static final String AUDIT = "audit.rbac.platform_role";
  private static final String SERVICE = PlatformRolePermissionService.class.getName();

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired PlatformRolePermissionContract rolePermissions;
  @Autowired PlatformRoleContract platformRoles;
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
    for (String user : users) {
      jdbc.update("DELETE FROM platform_role_assignment WHERE user_id = ?", user);
      jdbc.update("DELETE FROM platform_role_audit WHERE user_id = ? OR actor_user_id = ?", user, user);
    }
    for (String role : customRoles) {
      jdbc.update("DELETE FROM platform_role_assignment WHERE platform_role_id = ?", role);
      jdbc.update("DELETE FROM platform_role_permission WHERE platform_role_id = ?", role);
      jdbc.update("DELETE FROM platform_role_audit WHERE platform_role_id = ?", role);
      jdbc.update("DELETE FROM platform_role WHERE id = ?", role);
    }
  }

  private String staffWithMfa() {
    String id = "ident_" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_identity (id) VALUES (?)", id);
    jdbc.update("INSERT INTO \"user\" (id, email) VALUES (?, ?)", id, id + "@example.test");
    jdbc.update("INSERT INTO auth_mfa_factor (id, auth_identity_id, provider, status) VALUES (?, ?, 'totp', 'enabled')",
        "mfa_" + UUID.randomUUID(), id);
    users.add(id);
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

  private String actorWith(PlatformPermission... permissions) {
    String user = staffWithMfa();
    jdbc.update("INSERT INTO platform_role_assignment (user_id, platform_role_id, created_by) VALUES (?, ?, 'test')",
        user, role(permissions));
    return user;
  }

  private boolean has(String role, PlatformPermission permission) {
    return jdbc.queryForObject("SELECT count(*) FROM platform_role_permission WHERE platform_role_id = ? AND permission = ? "
        + "AND deleted_at IS NULL", Long.class, role, permission.code()) > 0;
  }

  private String templateId(String code) {
    return jdbc.queryForObject("SELECT id FROM platform_role WHERE code = ? AND deleted_at IS NULL", String.class, code);
  }

  @Test
  void addingAPermissionStoresItProofsItAuditsItAndAHistoryRowIsWritten() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_MANAGE, PlatformPermission.PLATFORM_CATALOG_READ);
    String role = role();

    PlatformRoleView view = rolePermissions.addPermission(actor, role, "platform.catalog.read", "proof");

    assertThat(view.permissions()).containsExactly("platform.catalog.read");
    assertThat(has(role, PlatformPermission.PLATFORM_CATALOG_READ)).isTrue();
    verify(stepUp).consume(actor, StepUpAction.PLATFORM_ROLE_CHANGE, role + ":platform.catalog.read", "proof");
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.platformRole.permissionAdded");
    PlatformRoleAuditPage page = rolePermissions.audit(actor, role, null, 0, 10);
    assertThat(page.total()).isEqualTo(1);
    assertThat(page.items().getFirst().action()).isEqualTo("permissionAdded");
    assertThat(page.items().getFirst().permission()).isEqualTo("platform.catalog.read");
    assertThat(page.items().getFirst().actorUserId()).isEqualTo(actor);
    assertThat(page.items().getFirst().userId()).isNull();
  }

  @Test
  void anAddReplayChangesNothingAndConsumesNoProof() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_MANAGE, PlatformPermission.PLATFORM_CATALOG_READ);
    String role = role(PlatformPermission.PLATFORM_CATALOG_READ);
    rolePermissions.addPermission(actor, role, "platform.catalog.read", null);
    verify(stepUp, never()).consume(any(), any(), any(), any());
    assertThat(rolePermissions.audit(actor, role, null, 0, 10).total()).isZero();
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.platformRole.permission.add.replay");
  }

  @Test
  void removingARestoredPermissionRoundTripsAndOrdersTheHistoryNewestFirst() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_MANAGE, PlatformPermission.PLATFORM_CATALOG_READ);
    String role = role();
    rolePermissions.addPermission(actor, role, "platform.catalog.read", "p1");
    rolePermissions.removePermission(actor, role, "platform.catalog.read", "p2");
    assertThat(has(role, PlatformPermission.PLATFORM_CATALOG_READ)).isFalse();
    rolePermissions.addPermission(actor, role, "platform.catalog.read", "p3");
    assertThat(has(role, PlatformPermission.PLATFORM_CATALOG_READ)).isTrue();
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.platformRole.permissionRemoved");

    PlatformRoleAuditPage page = rolePermissions.audit(actor, role, null, 0, 2);
    assertThat(page.total()).isEqualTo(3);
    assertThat(page.items()).extracting("action").containsExactly("permissionAdded", "permissionRemoved");
    assertThat(rolePermissions.audit(actor, role, null, 1, 2).items()).extracting("action").containsExactly("permissionAdded");
  }

  @Test
  void escalationAndAuthorizationAreRefusedBeforeAnyProof() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_MANAGE);
    String role = role();
    assertThatThrownBy(() -> rolePermissions.addPermission(actor, role, "platform.pricing.manage", "p"))
        .isInstanceOf(ForbiddenException.class);
    String grantOnly = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT);
    assertThatThrownBy(() -> rolePermissions.addPermission(grantOnly, role, "platform.roles.grant", "p"))
        .isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> rolePermissions.removePermission(grantOnly, role, "platform.roles.grant", "p"))
        .isInstanceOf(ForbiddenException.class);
    verify(stepUp, never()).consume(any(), any(), any(), any());
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.platformRole.permission.rejected status=403 reason=permissionNotHeld");
    logs.assertLogged(Severity.WARNING, PlatformPermissionResolver.class.getName(), "rbac.platformPermission.denied");
  }

  @Test
  void unknownRoleCodeAndMissingPermissionAreRefused() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_MANAGE, PlatformPermission.PLATFORM_CATALOG_READ);
    String role = role();
    assertThatThrownBy(() -> rolePermissions.addPermission(actor, "nope", "platform.catalog.read", "p"))
        .isInstanceOf(ResourceNotFoundException.class);
    assertThatThrownBy(() -> rolePermissions.addPermission(actor, role, "platform.nonsense", "p"))
        .isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> rolePermissions.addPermission(actor, role, " ", "p")).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> rolePermissions.removePermission(actor, role, "platform.catalog.read", "p"))
        .isInstanceOf(ResourceNotFoundException.class);
    verify(stepUp, never()).consume(any(), any(), any(), any());
  }

  @Test
  void aTemplateRoleKeepsItsOwnPermissionsButAnExtraOneCanBeRemoved() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_MANAGE, PlatformPermission.PLATFORM_FEEDBACK_IDEAS_MANAGE,
        PlatformPermission.PLATFORM_CATALOG_READ);
    String analyst = templateId(DefaultPlatformRoles.FEEDBACK_ANALYST);
    String admin = templateId(DefaultPlatformRoles.ADMIN);
    assertThatThrownBy(() -> rolePermissions.removePermission(actor, analyst, "platform.feedback.ideas.manage", "p"))
        .isInstanceOf(ConflictException.class);
    assertThatThrownBy(() -> rolePermissions.removePermission(actor, admin, "platform.catalog.read", "p"))
        .isInstanceOf(ConflictException.class);
    verify(stepUp, never()).consume(any(), any(), any(), any());
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.platformRole.permission.rejected status=409 reason=templatePermission");

    try {
      rolePermissions.addPermission(actor, analyst, "platform.catalog.read", "p1");
      rolePermissions.removePermission(actor, analyst, "platform.catalog.read", "p2");
      assertThat(has(analyst, PlatformPermission.PLATFORM_CATALOG_READ)).isFalse();
    } finally {
      jdbc.update("DELETE FROM platform_role_permission WHERE platform_role_id = ? AND permission = 'platform.catalog.read'", analyst);
      jdbc.update("DELETE FROM platform_role_audit WHERE platform_role_id = ?", analyst);
    }
  }

  @Test
  void removingTheLastManagersPermissionIsRefusedAndRollsBackProofAndHistory() {
    // The actor is the only holder of platform.roles.manage (other tests clean up their holders).
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_MANAGE);
    String roleOfActor = jdbc.queryForObject("SELECT platform_role_id FROM platform_role_assignment WHERE user_id = ?",
        String.class, actor);
    long others = jdbc.queryForObject("SELECT count(DISTINCT a.user_id) FROM platform_role_assignment a "
        + "JOIN platform_role_permission p ON p.platform_role_id = a.platform_role_id AND p.deleted_at IS NULL "
        + "WHERE p.permission = 'platform.roles.manage' AND a.deleted_at IS NULL AND a.user_id <> ?", Long.class, actor);
    org.junit.jupiter.api.Assumptions.assumeTrue(others == 0, "another holder of platform.roles.manage exists in the shared database");
    assertThatThrownBy(() -> rolePermissions.removePermission(actor, roleOfActor, "platform.roles.manage", "p"))
        .isInstanceOf(ConflictException.class);
    assertThat(has(roleOfActor, PlatformPermission.PLATFORM_ROLES_MANAGE)).isTrue();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM platform_role_audit WHERE platform_role_id = ?", Long.class,
        roleOfActor)).isZero();
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.platformRole.permission.rejected status=409 reason=lastManager");
  }

  @Test
  void assignmentChangesAreRecordedInTheHistoryAndFilterByUser() {
    String actor = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT, PlatformPermission.PLATFORM_ROLES_MANAGE,
        PlatformPermission.PLATFORM_CATALOG_READ);
    String role = role(PlatformPermission.PLATFORM_CATALOG_READ);
    String target = staffWithMfa();
    platformRoles.grant(actor, role, target, "p1");
    platformRoles.revoke(actor, role, target, "p2");

    PlatformRoleAuditPage byUser = rolePermissions.audit(actor, null, target, 0, 10);
    assertThat(byUser.items()).extracting("action").containsExactly("revoked", "granted");
    assertThat(byUser.items()).allSatisfy(item -> {
      assertThat(item.userId()).isEqualTo(target);
      assertThat(item.actorUserId()).isEqualTo(actor);
      assertThat(item.roleId()).isEqualTo(role);
      assertThat(item.permission()).isNull();
      assertThat(item.at()).isNotNull();
    });
    // A grant replay writes no row.
    platformRoles.grant(actor, role, target, "p3");
    platformRoles.grant(actor, role, target, null);
    assertThat(rolePermissions.audit(actor, role, target, 0, 10).total()).isEqualTo(3);
  }

  @Test
  void catalogAndAuditReadNeedManageOrGrantAndValidatePaging() {
    String reader = actorWith(PlatformPermission.PLATFORM_ROLES_GRANT);
    assertThat(rolePermissions.catalog(reader)).hasSize(22);
    String nobody = actorWith(PlatformPermission.PLATFORM_CATALOG_READ);
    assertThatThrownBy(() -> rolePermissions.catalog(nobody)).isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> rolePermissions.audit(nobody, null, null, 0, 10)).isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> rolePermissions.audit(reader, null, null, -1, 10)).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> rolePermissions.audit(reader, null, null, 0, 0)).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> rolePermissions.audit(reader, null, null, 0, 201)).isInstanceOf(BadRequestException.class);
  }
}
