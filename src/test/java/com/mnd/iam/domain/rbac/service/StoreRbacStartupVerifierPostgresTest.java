package com.mnd.iam.domain.rbac.service;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.rbac.repository.StoreRolePermissionRepository;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** E02-T01: the store RBAC startup verifier (store-api ADR-028 §3.7) on PostgreSQL 18. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class StoreRbacStartupVerifierPostgresTest {

  private static final String VERIFIER = StoreRbacStartupVerifier.class.getName();

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired StoreRbacStartupVerifier verifier;
  @Autowired StoreRolePermissionRepository permissions;
  @Autowired JdbcTemplate jdbc;

  @Test
  void passesOnTheShippedTemplatesAndValidRows() {
    assertThatCode(verifier::verify).doesNotThrowAnyException();
    logs.assertLogged(Severity.INFO, VERIFIER, "rbac.startup.verified templates=5");
  }

  @Test
  void failsOnAStoredUnknownPermission() {
    String role = "role_" + UUID.randomUUID();
    jdbc.update("INSERT INTO store_role (id, store_id, code, name) VALUES (?, ?, 'legacy', 'Legacy')",
        role, "store_" + UUID.randomUUID());
    jdbc.update("INSERT INTO store_role_permission (store_role_id, permission) VALUES (?, 'orders.legacy')", role);
    try {
      assertThatThrownBy(verifier::verify).isInstanceOf(IllegalStateException.class).hasMessageContaining("orders.legacy");
      logs.assertLogged(Severity.ERROR, VERIFIER, "rbac.startup.problem detail=\"stored permission 'orders.legacy' of store role '" + role);
      logs.assertLogged(Severity.CRITICAL, VERIFIER, "rbac.startup.failed problems=1 reason=invalidConfiguration");
    } finally {
      // Other test contexts start on this database; a leftover bad row would stop them.
      jdbc.update("DELETE FROM store_role_permission WHERE store_role_id = ?", role);
      jdbc.update("DELETE FROM store_role WHERE id = ?", role);
    }
  }

  @Test
  void ignoresSoftDeletedUnknownPermissions() {
    String role = "role_" + UUID.randomUUID();
    jdbc.update("INSERT INTO store_role (id, store_id, code, name) VALUES (?, ?, 'legacy', 'Legacy')",
        role, "store_" + UUID.randomUUID());
    jdbc.update("INSERT INTO store_role_permission (store_role_id, permission, deleted_at) VALUES (?, 'orders.legacy', now())", role);
    try {
      assertThatCode(verifier::verify).doesNotThrowAnyException();
    } finally {
      jdbc.update("DELETE FROM store_role_permission WHERE store_role_id = ?", role);
      jdbc.update("DELETE FROM store_role WHERE id = ?", role);
    }
  }

  @Test
  void failsOnATemplateWithAnUnknownPermission() {
    StoreRbacStartupVerifier broken = new StoreRbacStartupVerifier(
        new DefaultStoreRoles(List.of(new DefaultStoreRoleTemplate("packer", "Packer", Set.of("order.read", "orders.pack")))),
        permissions);

    assertThatThrownBy(broken::verify).isInstanceOf(IllegalStateException.class).hasMessageContaining("orders.pack");
    logs.assertLogged(Severity.ERROR, VERIFIER,
        "rbac.startup.problem detail=\"default role template 'packer' references unknown permission 'orders.pack'");
    logs.assertLogged(Severity.CRITICAL, VERIFIER, "rbac.startup.failed problems=1");
  }
}
