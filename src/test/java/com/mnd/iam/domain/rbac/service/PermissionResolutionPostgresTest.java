package com.mnd.iam.domain.rbac.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.dto.ResolvedPermissions;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** E02-T03: the read-only permission resolution on PostgreSQL. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class PermissionResolutionPostgresTest {

  private static final String SERVICE = PermissionResolutionService.class.getName();

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired PermissionResolutionContract resolution;
  @Autowired JdbcTemplate jdbc;

  private final java.util.List<String> identities = new java.util.ArrayList<>();
  private final java.util.List<String> roles = new java.util.ArrayList<>();
  private final java.util.List<String> platformRoles = new java.util.ArrayList<>();

  @AfterEach
  void cleanUp() {
    for (String user : identities) {
      jdbc.update("DELETE FROM user_rbac_role WHERE user_id = ?", user);
      jdbc.update("DELETE FROM platform_role_assignment WHERE user_id = ?", user);
    }
    for (String role : roles) {
      jdbc.update("DELETE FROM user_rbac_role WHERE rbac_role_id = ?", role);
      jdbc.update("DELETE FROM store_role_permission WHERE store_role_id = ?", role);
      jdbc.update("DELETE FROM store_role WHERE id = ?", role);
    }
    for (String role : platformRoles) {
      jdbc.update("DELETE FROM platform_role_assignment WHERE platform_role_id = ?", role);
      jdbc.update("DELETE FROM platform_role_permission WHERE platform_role_id = ?", role);
      jdbc.update("DELETE FROM platform_role WHERE id = ?", role);
    }
  }

  private String identity() {
    String id = "ident_" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_identity (id) VALUES (?)", id);
    identities.add(id);
    return id;
  }

  private String profile(String id) {
    jdbc.update("INSERT INTO \"user\" (id, email) VALUES (?, ?)", id, id + "@example.test");
    return id;
  }

  private String role(String store, String... permissions) {
    String id = "role_" + UUID.randomUUID();
    jdbc.update("INSERT INTO store_role (id, store_id, code, name) VALUES (?, ?, ?, 'R')", id, store, "c-" + id);
    for (String permission : permissions) {
      jdbc.update("INSERT INTO store_role_permission (store_role_id, permission) VALUES (?, ?)", id, permission);
    }
    roles.add(id);
    return id;
  }

  private void grant(String user, String role) {
    jdbc.update("INSERT INTO user_rbac_role (user_id, rbac_role_id, id) VALUES (?, ?, ?)", user, role, "g_" + UUID.randomUUID());
  }

  @Test
  void resolvesStorePermissionsPerStoreSortedAndUnioned() {
    String user = identity();
    String storeB = "store_b_" + UUID.randomUUID();
    String storeA = "store_a_" + UUID.randomUUID();
    grant(user, role(storeB, "order.read", "catalog.read"));
    grant(user, role(storeB, "order.read", "payment.read"));
    grant(user, role(storeA, "store.roles.manage"));

    ResolvedPermissions resolved = resolution.resolve(user);

    assertThat(resolved.authIdentityId()).isEqualTo(user);
    assertThat(resolved.storePermissions().keySet()).containsExactlyInAnyOrder(storeA, storeB);
    assertThat(resolved.inStore(storeB)).containsExactly("catalog.read", "order.read", "payment.read");
    assertThat(resolved.inStore(storeA)).containsExactly("store.roles.manage");
    assertThat(resolved.inStore("store_none")).isEmpty();
    assertThat(resolved.platformPermissions()).isEmpty();
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.permissions.resolved identity=");
    logs.assertNotContains("order.read", user + "@");
  }

  @Test
  void excludesSoftDeletedRolesPermissionsAndGrants() {
    String user = identity();
    String store = "store_" + UUID.randomUUID();
    String deletedRole = role(store, "order.read");
    grant(user, deletedRole);
    jdbc.update("UPDATE store_role SET deleted_at = now() WHERE id = ?", deletedRole);
    String deletedPermission = role(store, "payment.read");
    grant(user, deletedPermission);
    jdbc.update("UPDATE store_role_permission SET deleted_at = now() WHERE store_role_id = ?", deletedPermission);
    String deletedGrant = role(store, "catalog.read");
    grant(user, deletedGrant);
    jdbc.update("UPDATE user_rbac_role SET deleted_at = now() WHERE user_id = ? AND rbac_role_id = ?", user, deletedGrant);
    grant(user, role(store, "inventory.read"));

    assertThat(resolution.resolve(user).inStore(store)).containsExactly("inventory.read");
  }

  @Test
  void aDeletedProfileHoldsNothingButAMissingProfileKeepsItsGrants() {
    String store = "store_" + UUID.randomUUID();
    String noProfile = identity();
    grant(noProfile, role(store, "order.read"));
    assertThat(resolution.resolve(noProfile).inStore(store)).containsExactly("order.read");

    String deleted = profile(identity());
    grant(deleted, role(store, "order.read"));
    assertThat(resolution.resolve(deleted).inStore(store)).containsExactly("order.read");
    jdbc.update("UPDATE \"user\" SET deleted_at = now() WHERE id = ?", deleted);
    assertThat(resolution.resolve(deleted).storePermissions()).isEmpty();
  }

  @Test
  void platformPermissionsNeedStaffAndMfaAndAreSorted() {
    String user = profile(identity());
    String role = "prole_" + UUID.randomUUID();
    jdbc.update("INSERT INTO platform_role (id, code, name) VALUES (?, ?, 'T')", role, "t-" + role);
    jdbc.update("INSERT INTO platform_role_permission (platform_role_id, permission) VALUES (?, ?), (?, ?)", role,
        PlatformPermission.PLATFORM_PRICING_MANAGE.code(), role, PlatformPermission.PLATFORM_CATALOG_READ.code());
    platformRoles.add(role);
    jdbc.update("INSERT INTO platform_role_assignment (user_id, platform_role_id, created_by) VALUES (?, ?, 'test')", user, role);
    assertThat(resolution.resolve(user).platformPermissions()).as("no MFA").isEmpty();

    jdbc.update("INSERT INTO auth_mfa_factor (id, auth_identity_id, provider, status) VALUES (?, ?, 'totp', 'enabled')",
        "mfa_" + UUID.randomUUID(), user);
    assertThat(resolution.resolve(user).platformPermissions())
        .containsExactly("platform.catalog.read", "platform.pricing.manage");
  }

  @Test
  void blankAndUnknownIdentitiesResolveToNothing() {
    assertThat(resolution.resolve(null).storePermissions()).isEmpty();
    assertThat(resolution.resolve(" ").platformPermissions()).isEmpty();
    ResolvedPermissions unknown = resolution.resolve("ident_unknown_" + UUID.randomUUID());
    assertThat(unknown.storePermissions()).isEmpty();
    assertThat(unknown.platformPermissions()).isEmpty();
  }
}
