package com.mnd.iam.domain.rbac.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.ApiException;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.rbac.dto.StorePermission;
import com.mnd.iam.domain.rbac.dto.StoreRoleCreateRequest;
import com.mnd.iam.domain.rbac.dto.StoreRoleProvisioningResult;
import com.mnd.iam.domain.rbac.dto.StoreRoleUpdateRequest;
import com.mnd.iam.domain.rbac.dto.StoreRoleView;
import com.mnd.iam.domain.rbac.dto.StoreStatus;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** E02-T01: store role provisioning and the role and grant service on PostgreSQL 18. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE,
    properties = "spring.datasource.hikari.maximum-pool-size=6")
@Import(PostgresTestConfiguration.class)
class StoreRolePostgresTest {

  private static final String AUDIT = "audit.rbac.store_role";
  private static final String PROVISIONING = StoreRoleProvisioningService.class.getName();
  private static final String SERVICE = StoreRoleService.class.getName();
  private static final String RESOLVER = StorePermissionResolver.class.getName();
  private static final List<String> DEFAULT_CODES = List.of("owner", "manager", "warehouse", "driver", "risk-reviewer");

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired StoreRoleProvisioningContract provisioning;
  @Autowired StoreRoleContract roles;
  @Autowired StoreDirectory stores;
  @Autowired StoreDirectoryContract directory;
  @Autowired JdbcTemplate jdbc;

  // ----- fixtures -----

  private static String store() {
    return "store_" + UUID.randomUUID();
  }

  private static OffsetDateTime earlier() {
    return OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1);
  }

  private String identity() {
    String id = "ident_" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_identity (id) VALUES (?)", id);
    return id;
  }

  private String deletedIdentity() {
    String id = identity();
    jdbc.update("UPDATE auth_identity SET deleted_at = now() WHERE id = ?", id);
    return id;
  }

  /** A provisioned store; returns its owner. */
  private String provisionedStore(String store) {
    String owner = identity();
    provisioning.provisionDefaultRoles(store, owner, earlier());
    return owner;
  }

  private String roleId(String store, String code) {
    return jdbc.queryForObject(
        "SELECT id FROM store_role WHERE store_id = ? AND code = ? AND deleted_at IS NULL", String.class, store, code);
  }

  private long activeRoles(String store) {
    return jdbc.queryForObject("SELECT count(*) FROM store_role WHERE store_id = ? AND deleted_at IS NULL", Long.class, store);
  }

  private long holders(String store, String permission) {
    return jdbc.queryForObject("""
        SELECT count(DISTINCT a.user_id) FROM user_rbac_role a
        JOIN store_role r ON r.id = a.rbac_role_id AND r.deleted_at IS NULL
        JOIN store_role_permission p ON p.store_role_id = r.id AND p.deleted_at IS NULL
        WHERE r.store_id = ? AND p.permission = ? AND a.deleted_at IS NULL
        """, Long.class, store, permission);
  }

  private List<String> rolePermissions(String roleId) {
    return jdbc.queryForList("SELECT permission FROM store_role_permission WHERE store_role_id = ? "
        + "AND deleted_at IS NULL ORDER BY permission", String.class, roleId);
  }

  private static StoreRoleCreateRequest create(String code, String... permissions) {
    return new StoreRoleCreateRequest(code, "Role " + code, null, List.of(permissions));
  }

  /** A user who holds only a custom role with the given permissions in the store. */
  private String userWith(String store, String owner, String... permissions) {
    String code = "custom-" + UUID.randomUUID().toString().substring(0, 8);
    StoreRoleView role = roles.createRole(owner, store, create(code, permissions));
    String user = identity();
    roles.grantRole(owner, store, role.id(), user);
    return user;
  }

  private static <T> List<Future<T>> race(List<Callable<T>> calls) throws InterruptedException {
    ExecutorService pool = Executors.newFixedThreadPool(calls.size());
    CountDownLatch start = new CountDownLatch(1);
    try {
      List<Future<T>> futures = new ArrayList<>();
      for (Callable<T> call : calls) {
        futures.add(pool.submit(() -> {
          start.await();
          return call.call();
        }));
      }
      start.countDown();
      pool.shutdown();
      assertThat(pool.awaitTermination(30, TimeUnit.SECONDS)).isTrue();
      return futures;
    } finally {
      pool.shutdownNow();
    }
  }

  private static Throwable failure(Future<?> future) throws InterruptedException {
    try {
      future.get();
      return null;
    } catch (ExecutionException e) {
      return e.getCause();
    }
  }

  // ----- provisioning -----

  @Test
  void aPushWithAnOwnerRegistersTheStoreAndGrantsTheOwnerOnce() {
    String store = store();
    String owner = identity();
    var first = provisioning.push(store, StoreStatus.ACTIVE, earlier(), owner);
    assertThat(first.outcome()).isEqualTo(com.mnd.iam.domain.rbac.dto.StoreDirectoryChange.Outcome.REGISTERED);
    assertThat(first.ownership().ownerGranted()).isTrue();
    assertThat(activeRoles(store)).isEqualTo(5);
    assertThat(holders(store, "store.roles.manage")).isEqualTo(1);

    // A replay and a push naming another owner change nothing (ASSUMPTION: ownership moves through the role routes).
    var replay = provisioning.push(store, StoreStatus.ACTIVE, earlier(), owner);
    var other = provisioning.push(store, StoreStatus.ACTIVE, OffsetDateTime.now(ZoneOffset.UTC), identity());
    assertThat(replay.ownership().ownerGranted()).isFalse();
    assertThat(other.ownership().ownerGranted()).isFalse();
    assertThat(holders(store, "store.roles.manage")).isEqualTo(1);
    assertThat(stores.isActiveStore(store)).isTrue();
  }


  /** User decision 2026-12-05 (batch), 13a: store-api re-sends every active store with its owner and a NEWER changedAt. */
  @Test
  void aRepeatedActivePushWithALaterChangedAtIsAnOwnerUpdateNotADuplicate() {
    String store = store();
    String owner = identity();
    OffsetDateTime first = earlier().minusMinutes(10);
    var registered = provisioning.push(store, StoreStatus.ACTIVE, first, null);
    assertThat(registered.outcome()).isEqualTo(com.mnd.iam.domain.rbac.dto.StoreDirectoryChange.Outcome.REGISTERED);
    assertThat(holders(store, "store.roles.manage")).isZero();

    var resent = provisioning.push(store, StoreStatus.ACTIVE, first.plusMinutes(5), owner);
    assertThat(resent.outcome()).as("same status, later changedAt: accepted, not stale")
        .isEqualTo(com.mnd.iam.domain.rbac.dto.StoreDirectoryChange.Outcome.UNCHANGED);
    assertThat(resent.ownership()).isNotNull();
    assertThat(resent.ownership().ownerGranted()).isTrue();
    assertThat(activeRoles(store)).isEqualTo(5);
    assertThat(holders(store, "store.roles.manage")).isEqualTo(1);

    // The same re-send again (idempotent), an older one, and one naming another person change nothing.
    var again = provisioning.push(store, StoreStatus.ACTIVE, first.plusMinutes(6), owner);
    var older = provisioning.push(store, StoreStatus.ACTIVE, first.plusMinutes(1), identity());
    var other = provisioning.push(store, StoreStatus.ACTIVE, first.plusMinutes(7), identity());
    assertThat(again.ownership().ownerGranted()).isFalse();
    assertThat(older.outcome()).isEqualTo(com.mnd.iam.domain.rbac.dto.StoreDirectoryChange.Outcome.STALE);
    assertThat(older.ownership() == null || !older.ownership().ownerGranted()).isTrue();
    assertThat(other.ownership().ownerGranted()).isFalse();
    assertThat(holders(store, "store.roles.manage")).isEqualTo(1);
    assertThat(activeRoles(store)).isEqualTo(5);
  }
  @Test
  void aPushWithoutAnOwnerOnlyRegistersTheStore() {
    String store = store();
    var result = provisioning.push(store, StoreStatus.ACTIVE, earlier(), null);
    assertThat(result.ownership()).isNull();
    assertThat(activeRoles(store)).isZero();
    assertThat(stores.isActiveStore(store)).isTrue();
  }

  @Test
  void aPushWithAnUnknownOwnerIsRefusedAndRegistersNothing() {
    String store = store();
    assertThatThrownBy(() -> provisioning.push(store, StoreStatus.ACTIVE, earlier(), "ident_missing_" + UUID.randomUUID()))
        .isInstanceOf(ResourceNotFoundException.class);
    assertThatThrownBy(() -> provisioning.push(store, StoreStatus.ACTIVE, earlier(), deletedIdentity()))
        .isInstanceOf(ResourceNotFoundException.class);
    assertThat(stores.isActiveStore(store)).as("rolled back with the refusal").isFalse();
    assertThat(activeRoles(store)).isZero();
  }

  @Test
  void anOwnerSentWithADeactivationOrAfterANewerDeactivationIsIgnored() {
    String store = store();
    var off = provisioning.push(store, StoreStatus.DEACTIVATED, earlier(), identity());
    assertThat(off.ownership()).isNull();
    assertThat(activeRoles(store)).isZero();
    // An older "active" push is stale; the store stays deactivated and gets no roles.
    var stale = provisioning.push(store, StoreStatus.ACTIVE, earlier().minusMinutes(5), identity());
    assertThat(stale.ownership()).isNull();
    assertThat(activeRoles(store)).isZero();
    assertThat(stores.isActiveStore(store)).isFalse();
  }

  @Test
  void provisioningRegistersTheStoreCreatesTheDefaultRolesAndGrantsOwner() {
    String store = store();
    String owner = identity();

    StoreRoleProvisioningResult result = provisioning.provisionDefaultRoles(store, owner, earlier());

    assertThat(result.createdRoleCodes()).containsExactlyElementsOf(DEFAULT_CODES);
    assertThat(result.ownerGranted()).isTrue();
    assertThat(stores.isActiveStore(store)).isTrue();
    DefaultStoreRoles defaults = new DefaultStoreRoles();
    for (DefaultStoreRoleTemplate template : defaults.templates()) {
      assertThat(rolePermissions(roleId(store, template.code())))
          .as(template.code()).containsExactlyElementsOf(template.permissionCodes().stream().sorted().toList());
    }
    assertThat(holders(store, StorePermission.STORE_ROLES_MANAGE.code())).isEqualTo(1);
    logs.assertLogged(Severity.NOTICE, "audit.rbac.store_directory", "rbac.storeDirectory.registered store=" + store);
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.storeRole.created store=" + store);
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.storeRole.granted store=" + store);
    logs.assertLogged(Severity.INFO, PROVISIONING, "rbac.storeRole.provisioned store=" + store);
  }

  @Test
  void aRerunCreatesAndGrantsNothing() {
    String store = store();
    String owner = provisionedStore(store);
    String other = identity();

    StoreRoleProvisioningResult again = provisioning.provisionDefaultRoles(store, owner, earlier());
    StoreRoleProvisioningResult otherOwner = provisioning.provisionDefaultRoles(store, other, earlier());

    assertThat(again.createdRoleCodes()).isEmpty();
    assertThat(again.ownerGranted()).isFalse();
    assertThat(otherOwner.ownerGranted()).isFalse();
    assertThat(activeRoles(store)).isEqualTo(5);
    assertThat(holders(store, StorePermission.STORE_ROLES_MANAGE.code())).isEqualTo(1);
  }

  @Test
  void ownerIsNotGrantedAgainWhileAnotherManagerExists() {
    String store = store();
    String first = provisionedStore(store);
    String second = identity();
    String ownerRole = roleId(store, "owner");
    roles.grantRole(first, store, ownerRole, second);
    roles.revokeRole(second, store, ownerRole, first);

    assertThat(provisioning.provisionDefaultRoles(store, first, earlier()).ownerGranted()).isFalse();
    assertThat(jdbc.queryForObject("SELECT count(*) FROM user_rbac_role WHERE user_id = ? AND deleted_at IS NULL",
        Long.class, first)).isZero();
  }

  @Test
  void anUnknownOrDeletedIdentityIs404AndNothingIsWritten() {
    for (String owner : new String[] {"ident_" + UUID.randomUUID(), deletedIdentity(), null, " "}) {
      String store = store();
      assertThatThrownBy(() -> provisioning.provisionDefaultRoles(store, owner, earlier()))
          .isInstanceOf(ResourceNotFoundException.class).hasMessage("Identity was not found");
      assertThat(stores.isActiveStore(store)).as("rolled back").isFalse();
      assertThat(activeRoles(store)).isZero();
    }
    logs.assertLogged(Severity.INFO, PROVISIONING, "rbac.storeRole.provision.rejected status=404 reason=identityNotFound");
  }

  @Test
  void aNewerDeactivationWinsAndTheStoreIsNotProvisioned() {
    String store = store();
    OffsetDateTime created = earlier();
    directory.applyChange(store, StoreStatus.DEACTIVATED, created.plusSeconds(30));

    assertThatThrownBy(() -> provisioning.provisionDefaultRoles(store, identity(), created))
        .isInstanceOf(ResourceNotFoundException.class).hasMessage("Store was not found");
    assertThat(activeRoles(store)).isZero();
  }

  @Test
  void invalidStoreIdsOrTimesAre400() {
    String owner = identity();
    assertThatThrownBy(() -> provisioning.provisionDefaultRoles(" ", owner, earlier()))
        .isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> provisioning.provisionDefaultRoles(store(), owner, null))
        .isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> provisioning.provisionDefaultRoles(store(), owner, earlier().plusHours(1)))
        .isInstanceOf(BadRequestException.class);
  }

  @Test
  void concurrentFirstProvisioningsCreateOneSetOfRoles() throws Exception {
    String store = store();
    String owner = identity();
    OffsetDateTime created = earlier();

    List<Future<StoreRoleProvisioningResult>> results = race(List.of(
        () -> provisioning.provisionDefaultRoles(store, owner, created),
        () -> provisioning.provisionDefaultRoles(store, owner, created)));

    long granted = 0;
    for (Future<StoreRoleProvisioningResult> result : results) {
      granted += result.get().ownerGranted() ? 1 : 0;
    }
    assertThat(granted).isEqualTo(1);
    assertThat(activeRoles(store)).isEqualTo(5);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM store_role WHERE store_id = ?", Long.class, store)).isEqualTo(5);
  }

  // ----- actor checks and lookups -----

  @Test
  void aNonMemberGets403BeforeAnyRoleLookup() {
    String store = store();
    provisionedStore(store);
    String stranger = identity();
    String missingRole = "role_" + UUID.randomUUID();

    assertThatThrownBy(() -> roles.listRoles(stranger, store)).isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> roles.listRoles(null, store)).isInstanceOf(ForbiddenException.class);
    // An unknown role id would be 404; the actor check comes first.
    assertThatThrownBy(() -> roles.deleteRole(stranger, store, missingRole)).isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> roles.grantRole(stranger, store, missingRole, stranger)).isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> roles.updateRole(stranger, store, missingRole, null)).isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> roles.createRole(stranger, store, null)).isInstanceOf(ForbiddenException.class);
    logs.assertLogged(Severity.INFO, RESOLVER, "rbac.storePermission.denied store=" + store);
  }

  @Test
  void aMemberOfAnotherStoreGets403AndARoleOfAnotherStoreIs404() {
    String storeA = store();
    String storeB = store();
    String ownerA = provisionedStore(storeA);
    provisionedStore(storeB);
    String roleOfB = roleId(storeB, "driver");

    assertThatThrownBy(() -> roles.listRoles(ownerA, storeB)).isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> roles.deleteRole(ownerA, storeA, roleOfB))
        .isInstanceOf(ResourceNotFoundException.class).hasMessage("Role was not found in this store");
    assertThat(activeRoles(storeB)).isEqualTo(5);
  }

  @Test
  void listsTheStoresRolesSortedByCodeForManagersAndGranters() {
    String store = store();
    String owner = provisionedStore(store);
    String granter = userWith(store, owner, StorePermission.STORE_ROLES_GRANT.code());
    String driverOnly = userWith(store, owner, StorePermission.FULFILLMENT_SELF_DELIVERY.code());

    List<StoreRoleView> listed = roles.listRoles(owner, store);
    assertThat(listed).extracting(StoreRoleView::code).isSorted().contains("owner", "manager", "driver");
    assertThat(listed).filteredOn(view -> view.code().equals("driver")).singleElement()
        .extracting(StoreRoleView::permissions).isEqualTo(List.of("fulfillment.self_delivery"));
    assertThat(roles.listRoles(granter, store)).hasSameSizeAs(listed);
    assertThatThrownBy(() -> roles.listRoles(driverOnly, store)).isInstanceOf(ForbiddenException.class);
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.storeRole.listed store=" + store + " count=");
  }

  // ----- create, update, delete -----

  @Test
  void createsARoleAndAuditsIt() {
    String store = store();
    String owner = provisionedStore(store);

    StoreRoleView role = roles.createRole(owner, store,
        new StoreRoleCreateRequest("packer", "  Packer  ", "Packs orders", List.of(" order.read ", "fulfillment.warehouse")));

    assertThat(role.name()).isEqualTo("Packer");
    assertThat(role.permissions()).containsExactly("fulfillment.warehouse", "order.read");
    assertThat(rolePermissions(role.id())).containsExactly("fulfillment.warehouse", "order.read");
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.storeRole.created store=" + store + " role=" + role.id()
        + " roleCode=packer permissions=[fulfillment.warehouse, order.read] actor=" + owner);
  }

  @Test
  void rejectsInvalidRequests() {
    String store = store();
    String owner = provisionedStore(store);

    assertThatThrownBy(() -> roles.createRole(owner, store, create("packer", "store.roles.unknown")))
        .isInstanceOf(BadRequestException.class).hasMessage("Unknown permission: store.roles.unknown");
    assertThatThrownBy(() -> roles.createRole(owner, store, create("Bad Code", "order.read")))
        .isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> roles.createRole(owner, store, create("x".repeat(65), "order.read")))
        .isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> roles.createRole(owner, store, new StoreRoleCreateRequest("packer", " ", null, List.of())))
        .isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> roles.createRole(owner, store,
        new StoreRoleCreateRequest("packer", "Packer", "d".repeat(1001), List.of()))).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> roles.createRole(owner, store, new StoreRoleCreateRequest("packer", "Packer", null, null)))
        .isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> roles.createRole(owner, store, create("driver", "fulfillment.self_delivery")))
        .isInstanceOf(ConflictException.class).hasMessage("A role with this code already exists in the store");
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.storeRole.rejected status=400 reason=unknownPermission");
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.storeRole.rejected status=409 reason=duplicateCode");
  }

  @Test
  void updateReplacesNameDescriptionAndPermissionsAndRestoresRemovedRows() {
    String store = store();
    String owner = provisionedStore(store);
    String warehouse = roleId(store, "warehouse");

    StoreRoleView narrowed = roles.updateRole(owner, store, warehouse,
        new StoreRoleUpdateRequest("Stock", "Stock room", List.of("fulfillment.warehouse")));
    assertThat(narrowed.code()).isEqualTo("warehouse");
    assertThat(rolePermissions(warehouse)).containsExactly("fulfillment.warehouse");

    roles.updateRole(owner, store, warehouse,
        new StoreRoleUpdateRequest("Stock", null, List.of("fulfillment.warehouse", "order.read")));
    assertThat(rolePermissions(warehouse)).containsExactly("fulfillment.warehouse", "order.read");
    assertThat(jdbc.queryForObject("SELECT count(*) FROM store_role_permission WHERE store_role_id = ? AND permission = ?",
        Long.class, warehouse, "order.read")).as("restored, not duplicated").isEqualTo(1);
    assertThat(jdbc.queryForObject("SELECT name FROM store_role WHERE id = ?", String.class, warehouse)).isEqualTo("Stock");
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.storeRole.updated store=" + store + " role=" + warehouse);
  }

  @Test
  void deletingARoleRevokesItsGrants() {
    String store = store();
    String owner = provisionedStore(store);
    String driverRole = roleId(store, "driver");
    String driver = identity();
    roles.grantRole(owner, store, driverRole, driver);

    roles.deleteRole(owner, store, driverRole);

    assertThat(activeRoles(store)).isEqualTo(4);
    assertThat(jdbc.queryForObject("SELECT deleted_at IS NOT NULL FROM user_rbac_role WHERE user_id = ? AND rbac_role_id = ?",
        Boolean.class, driver, driverRole)).isTrue();
    assertThat(rolePermissions(driverRole)).isEmpty();
    assertThatThrownBy(() -> roles.deleteRole(owner, store, driverRole)).isInstanceOf(ResourceNotFoundException.class);
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.storeRole.deleted store=" + store + " role=" + driverRole
        + " roleCode=driver revokedGrants=1");
  }

  // ----- grants -----

  @Test
  void grantsAreIdempotentAndARegrantRestoresTheRow() {
    String store = store();
    String owner = provisionedStore(store);
    String driverRole = roleId(store, "driver");
    String driver = identity();

    roles.grantRole(owner, store, driverRole, driver);
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.storeRole.granted store=" + store + " role=" + driverRole
        + " roleCode=driver user=" + driver + " actor=" + owner);
    roles.grantRole(owner, store, driverRole, driver);
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.storeRole.grant.replay store=" + store);

    roles.revokeRole(owner, store, driverRole, driver);
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.storeRole.revoked store=" + store + " role=" + driverRole);
    assertThatThrownBy(() -> roles.revokeRole(owner, store, driverRole, driver))
        .isInstanceOf(ResourceNotFoundException.class).hasMessage("The user does not hold this role");

    roles.grantRole(owner, store, driverRole, driver);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM user_rbac_role WHERE user_id = ? AND rbac_role_id = ? "
        + "AND deleted_at IS NULL", Long.class, driver, driverRole)).isEqualTo(1);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM user_rbac_role WHERE user_id = ?", Long.class, driver)).isEqualTo(1);
  }

  @Test
  void grantingToAnUnknownOrDeletedIdentityIs404() {
    String store = store();
    String owner = provisionedStore(store);
    String driverRole = roleId(store, "driver");

    for (String user : new String[] {"ident_" + UUID.randomUUID(), deletedIdentity(), null}) {
      assertThatThrownBy(() -> roles.grantRole(owner, store, driverRole, user))
          .isInstanceOf(ResourceNotFoundException.class).hasMessage("User was not found");
    }
  }

  // ----- escalation guards -----

  @Test
  void actorsCannotGiveOrTakePermissionsTheyDoNotHold() {
    String store = store();
    String owner = provisionedStore(store);
    String manager = identity();
    roles.grantRole(owner, store, roleId(store, "manager"), manager);
    String roleAdmin = userWith(store, owner, StorePermission.STORE_ROLES_MANAGE.code());
    String someone = identity();

    // manager holds store.roles.grant but not store.roles.manage, so cannot manage roles at all
    assertThatThrownBy(() -> roles.createRole(manager, store, create("x1", "order.read")))
        .isInstanceOf(ForbiddenException.class);
    // the manager cannot grant owner, whose permissions exceed the manager's
    assertThatThrownBy(() -> roles.grantRole(manager, store, roleId(store, "owner"), someone))
        .isInstanceOf(ForbiddenException.class);
    // but can grant a role inside its own permissions
    roles.grantRole(manager, store, roleId(store, "driver"), someone);
    // a role admin cannot create or widen a role beyond its own permissions
    assertThatThrownBy(() -> roles.createRole(roleAdmin, store, create("x2", "order.read")))
        .isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> roles.updateRole(roleAdmin, store, roleId(store, "driver"),
        new StoreRoleUpdateRequest("Driver", null, List.of("fulfillment.self_delivery"))))
        .isInstanceOf(ForbiddenException.class);
    // the manager cannot revoke the owner role either
    assertThatThrownBy(() -> roles.revokeRole(manager, store, roleId(store, "owner"), owner))
        .isInstanceOf(ForbiddenException.class);
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.storeRole.rejected status=403 reason=permissionNotHeld");
  }

  // ----- last-owner protection -----

  @Test
  void theStoreAlwaysKeepsAStoreRolesManageHolder() {
    String store = store();
    String owner = provisionedStore(store);
    String ownerRole = roleId(store, "owner");
    List<String> allButManage = Arrays.stream(StorePermission.values())
        .filter(permission -> permission != StorePermission.STORE_ROLES_MANAGE)
        .map(StorePermission::code).toList();

    assertThatThrownBy(() -> roles.revokeRole(owner, store, ownerRole, owner))
        .isInstanceOf(ConflictException.class).hasMessageContaining("store.roles.manage");
    assertThatThrownBy(() -> roles.deleteRole(owner, store, ownerRole)).isInstanceOf(ConflictException.class);
    assertThatThrownBy(() -> roles.updateRole(owner, store, ownerRole, new StoreRoleUpdateRequest("Owner", null, allButManage)))
        .isInstanceOf(ConflictException.class);

    assertThat(holders(store, StorePermission.STORE_ROLES_MANAGE.code())).isEqualTo(1);
    assertThat(rolePermissions(ownerRole)).contains("store.roles.manage");
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.storeRole.rejected status=409 reason=lastManager");
  }

  @Test
  void twoOwnersRevokingEachOtherAtOnceLeaveExactlyOne() throws Exception {
    String store = store();
    String first = provisionedStore(store);
    String second = identity();
    String ownerRole = roleId(store, "owner");
    roles.grantRole(first, store, ownerRole, second);

    List<Future<Boolean>> results = race(List.<Callable<Boolean>>of(
        () -> { roles.revokeRole(first, store, ownerRole, second); return true; },
        () -> { roles.revokeRole(second, store, ownerRole, first); return true; }));

    int succeeded = 0;
    for (Future<Boolean> result : results) {
      Throwable failure = failure(result);
      if (failure == null) {
        succeeded++;
      } else {
        assertThat(failure).isInstanceOfAny(ForbiddenException.class, ConflictException.class);
        assertThat(failure).isInstanceOf(ApiException.class);
      }
    }
    assertThat(succeeded).isEqualTo(1);
    assertThat(holders(store, StorePermission.STORE_ROLES_MANAGE.code())).isEqualTo(1);
  }
}
