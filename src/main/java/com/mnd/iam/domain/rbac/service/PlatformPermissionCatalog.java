package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.dto.PlatformPermissionView;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * One-line descriptions of the platform permission catalog, for the pick list of the role editor
 * ({@code GET /system/iam/platform-permissions}). {@code PlatformPermissionCatalogTest} fails when a code has none.
 */
final class PlatformPermissionCatalog {

  private static final Map<PlatformPermission, String> DESCRIPTIONS = new EnumMap<>(PlatformPermission.class);

  static {
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_ROLES_MANAGE, "Change the permissions of platform roles.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_ROLES_GRANT, "Assign and revoke platform roles.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_FEEDBACK_SURVEYS_MANAGE,
        "Create, publish, and close platform surveys and read their results.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_FEEDBACK_IDEAS_MANAGE,
        "Read platform ideas, reply, change status, and mark ideas public.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_SALES_CHANNELS_MANAGE, "Manage the shared sales channels.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_CATALOG_READ, "Read the shared catalog in every status.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_CATALOG_MANAGE, "Manage the shared catalog.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_INVENTORY_READ, "Read the shared inventory.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_INVENTORY_MANAGE, "Manage the shared inventory.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_CUSTOMER_FIELD_POLICY_MANAGE,
        "Set a store's customer field policy (each change also needs a step-up proof).");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_LOCALMARKET_MANAGE,
        "Run the local market: clusters, stall verification, fees, and the intent dictionary.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_PRICING_MANAGE, "Manage all pricing data.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_API_KEYS_MANAGE, "Manage publishable API keys of any store.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_PROMOTION_MANAGE,
        "Manage the shared promotions, campaigns, and campaign budgets.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_DEVTOOLS_USE, "Use the assistant's devtools tools (development and staging).");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_WORKFLOWS_OPERATE, "Retry, resume, and cancel stalled workflow executions.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_IAM_MFA_RESET, "Reset another person's MFA (audited, needs a step-up proof).");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_IAM_CLIENTS_MANAGE,
        "Provision service, POS, and Mini App client credentials and rotate their secrets.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_NOTIFICATIONS_READ, "Read the staff notification delivery log.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_SEARCH_READ, "Read the search index status.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_UI_DEFAULTS_MANAGE, "Manage the platform-wide default layout configuration.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_CHAT_MODERATE,
        "Review buyer reports of chat messages, read the reported conversation and resolve a report.");
    DESCRIPTIONS.put(PlatformPermission.PLATFORM_WORKFLOWS_READ, "View the workflow execution list, detail, and dashboard (read-only).");
  }

  private PlatformPermissionCatalog() {}

  /** The whole catalog in declaration order. */
  static List<PlatformPermissionView> all() {
    return Arrays.stream(PlatformPermission.values())
        .map(permission -> new PlatformPermissionView(permission.code(), DESCRIPTIONS.get(permission))).toList();
  }
}
