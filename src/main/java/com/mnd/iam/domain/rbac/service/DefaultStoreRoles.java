package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.domain.rbac.dto.StorePermission;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * The code-defined default role templates (store-api ADR-028 §3.4), copied from store-api
 * {@code DefaultStoreRoles} at {@code d2e6085}; {@code DefaultStoreRolesParityTest} compares them
 * with {@code src/test/resources/rbac/default-store-roles.txt}.
 *
 * <p>A template change reaches only roles created afterwards; stores keep editable copies. A
 * permission added to a template therefore needs a forward migration for existing roles.
 */
@Component
public class DefaultStoreRoles {

  public static final String OWNER = "owner";

  private final List<DefaultStoreRoleTemplate> templates;

  @Autowired
  public DefaultStoreRoles() {
    this(List.of(
        new DefaultStoreRoleTemplate(OWNER, "Owner", codes(StorePermission.values())),
        new DefaultStoreRoleTemplate("manager", "Manager", codes(
            StorePermission.STORE_ROLES_GRANT,
            StorePermission.CUSTOMER_GROUPS_MANAGE,
            StorePermission.FULFILLMENT_WAREHOUSE,
            StorePermission.FULFILLMENT_SELF_DELIVERY,
            StorePermission.FULFILLMENT_RISK_CLEARANCE,
            StorePermission.FEEDBACK_MODERATE,
            StorePermission.FEEDBACK_SURVEYS_MANAGE,
            StorePermission.FEEDBACK_IDEAS_MANAGE,
            StorePermission.PAYMENT_MANAGE,
            StorePermission.PAYMENT_READ,
            StorePermission.STORE_SETTINGS_MANAGE,
            StorePermission.ORDER_READ,
            StorePermission.ORDER_MANAGE,
            StorePermission.CUSTOMER_CONTACT_READ,
            StorePermission.CATALOG_READ,
            StorePermission.INVENTORY_READ,
            StorePermission.CUSTOMER_READ,
            StorePermission.BOOKING_READ,
            StorePermission.BOOKING_MANAGE,
            StorePermission.LOCALMARKET_READ,
            StorePermission.LOCALMARKET_MANAGE)),
        new DefaultStoreRoleTemplate("warehouse", "Warehouse", codes(
            StorePermission.FULFILLMENT_WAREHOUSE,
            StorePermission.ORDER_READ,
            StorePermission.INVENTORY_READ)),
        new DefaultStoreRoleTemplate("driver", "Driver", codes(
            StorePermission.FULFILLMENT_SELF_DELIVERY)),
        new DefaultStoreRoleTemplate("risk-reviewer", "Risk reviewer", codes(
            StorePermission.FULFILLMENT_RISK_CLEARANCE,
            StorePermission.ORDER_READ))));
  }

  /** For tests of the startup verifier. */
  DefaultStoreRoles(List<DefaultStoreRoleTemplate> templates) {
    this.templates = List.copyOf(templates);
  }

  public List<DefaultStoreRoleTemplate> templates() {
    return templates;
  }

  private static Set<String> codes(StorePermission... permissions) {
    return Arrays.stream(permissions).map(StorePermission::code).collect(Collectors.toSet());
  }
}
