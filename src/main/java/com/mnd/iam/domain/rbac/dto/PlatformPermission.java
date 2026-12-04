package com.mnd.iam.domain.rbac.dto;

import java.util.Arrays;
import java.util.Optional;

/**
 * Platform permissions (store-api ADR-036 D2, §3; copied 2026-12-02, E02-T02): a code-defined, append-only catalog, separate from
 * {@link StorePermission} so a store-level escalation can never become a platform one. A stored
 * code missing from this catalog fails application startup. {@code PlatformPermissionParityTest} compares it
 * with {@code src/test/resources/rbac/platform-permissions.txt}; ADR and task numbers in comments are store-api's.
 */
public enum PlatformPermission {
  /** Change platform roles' permissions (custom roles arrive with E11). */
  PLATFORM_ROLES_MANAGE("platform.roles.manage"),
  /** Assign and revoke platform roles. */
  PLATFORM_ROLES_GRANT("platform.roles.grant"),
  /** Create, publish, and close platform surveys and read their results (ADR-035). */
  PLATFORM_FEEDBACK_SURVEYS_MANAGE("platform.feedback.surveys.manage"),
  /** Read platform ideas, reply, change status, and mark ideas public (ADR-035). */
  PLATFORM_FEEDBACK_IDEAS_MANAGE("platform.feedback.ideas.manage"),
  /**
   * ADR-038 D6 (E03-T11): manage the shared sales channels from any active store's staff routes.
   */
  PLATFORM_SALES_CHANNELS_MANAGE("platform.sales_channels.manage"),
  /** ADR-038 D6 (E04-T08): read the shared catalog in every status from any active store. */
  PLATFORM_CATALOG_READ("platform.catalog.read"),
  /** ADR-038 D6 (E04-T08): manage the shared catalog from any active store's staff routes. */
  PLATFORM_CATALOG_MANAGE("platform.catalog.manage"),
  /** ADR-038 D6 (E04-T09): read the shared inventory from any active store's staff routes. */
  PLATFORM_INVENTORY_READ("platform.inventory.read"),
  /** ADR-038 D6 (E04-T09): manage the shared inventory from any active store's staff routes. */
  PLATFORM_INVENTORY_MANAGE("platform.inventory.manage"),
  /**
   * ADR-038 D7 (E06-T12): set a store's customer field policy, which decides the customer fields
   * beyond the base set that the store's staff may see. Each change also needs a
   * {@code STORE_SETTINGS_CHANGE} step-up proof for the store (OD6-A).
   */
  PLATFORM_CUSTOMER_FIELD_POLICY_MANAGE("platform.customer.field_policy.manage"),
  /**
   * ADR-047 D15 (E02-T23): run the local market: clusters, stall verification, fee top-ups and
   * adjustments, fee settings, and the intent dictionary. Like every platform code it is
   * effective only with an enabled MFA factor (ADR-036). Defaults grant it to
   * {@code platform-admin} only (D4).
   */
  PLATFORM_LOCALMARKET_MANAGE("platform.localmarket.manage"),
  /**
   * ADR-052 D3, D4 (E02-T22): manage all pricing data (shared price lists and variant prices, and
   * every store's owned pricing data) from any active store's staff routes (ADR-038 D6). Like
   * every platform code it is effective only with an enabled MFA factor (ADR-036). Defaults grant
   * it to {@code platform-admin} only.
   */
  PLATFORM_PRICING_MANAGE("platform.pricing.manage"),
  /**
   * ADR-038 D6/D8 (E02-T19 OD3): manage <em>publishable</em> API keys and their sales-channel
   * links from any active store's staff routes. It never covers secret keys, which stay
   * operator-provisioned until E11 decides otherwise. Like every platform code it is effective
   * only with an enabled MFA factor (ADR-036). Defaults grant it to {@code platform-admin} only.
   */
  PLATFORM_API_KEYS_MANAGE("platform.api_keys.manage"),
  /**
   * ADR-038 D6, ADR-052 D3/D4 (E05-T11): manage the shared promotions, campaigns, and campaign
   * budgets from any active store's staff routes. Like every platform code it is effective only
   * with an enabled MFA factor (ADR-036). Defaults grant it to {@code platform-admin} only.
   */
  PLATFORM_PROMOTION_MANAGE("platform.promotion.manage"),
  /**
   * ADR-045 D4 (E02-T21): use the assistant's devtools MCP tools (dev and staging only, ADR-045 D6).
   * Like every platform code it is effective only with an enabled MFA factor (ADR-036). Defaults
   * grant it to {@code platform-admin} only, through the startup template sync (no migration).
   * Nothing but the assistant module reads it.
   */
  PLATFORM_DEVTOOLS_USE("platform.devtools.use"),
  /**
   * IAM addition (user decision 2026-12-03, Q21): retry, resume, and cancel stalled store saga executions
   * (store-api {@code modules.system}, {@code workflow_execution}). store-api adds the same code to its catalog;
   * until its source carries it, {@code PlatformPermissionParityTest} lists it in {@code IAM_ADDITIONS}.
   * Like every platform code it is effective only with an enabled MFA factor. {@code platform-admin} holds it.
   */
  PLATFORM_WORKFLOWS_OPERATE("platform.workflows.operate"),
  /**
   * IAM only (user decision 2026-12-03, Q18, E04-T06): administrative reset of another person's MFA when
   * self-service is unavailable. Every reset is audited and needs a step-up proof. {@code platform-admin} holds it.
   */
  PLATFORM_IAM_MFA_RESET("platform.iam.mfa.reset"),
  /**
   * IAM only (user decision 2026-12-03, Q20; the name is confirmed by user decision 2026-12-04 (I5)): provision service,
   * POS, and Mini App client credentials and rotate their secrets through the restricted platform route. Each call also
   * needs a step-up proof. {@code platform-admin} holds it.
   */
  PLATFORM_IAM_CLIENTS_MANAGE("platform.iam.clients.manage"),
  /**
   * Catalog parity with store-api (IAM-REQ-2026-12-03-notification-search-read-permissions, store ADR-086 D2): read the
   * staff notification delivery log. Confirmed by user decision 2026-12-03 (D): code parity with store-api.
   * Like every platform code it is effective only with an enabled MFA factor. {@code platform-admin} holds it.
   */
  PLATFORM_NOTIFICATIONS_READ("platform.notifications.read"),
  /**
   * Catalog parity with store-api (same request, store ADR-086 D2): read the search index status. Confirmed by user decision
   * 2026-12-03 (D): code parity with store-api. Effective only with an enabled MFA factor.
   * {@code platform-admin} holds it.
   */
  PLATFORM_SEARCH_READ("platform.search.read"),
  /**
   * Catalog parity (user decision 2026-12-03 (decision 26b), approved): manage the platform-wide default layout
   * configuration (admin and store-api UI defaults). Effective only with an enabled MFA factor. {@code platform-admin}
   * holds it. The store-api snapshot does not carry it yet, so the parity tests list it in {@code IAM_ADDITIONS}.
   */
  PLATFORM_UI_DEFAULTS_MANAGE("platform.ui.defaults.manage"),
  /**
   * Catalog parity (STORE-REQ-2026-12-03-platform-chat-moderate, store ADR-084 A7): read the queue of buyer reports of chat
   * messages, read the reported conversation, and resolve a report. The code name is confirmed by user decision 2026-12-04 (G)
   * (store ADR-084 A7). Effective only with an enabled MFA factor. {@code platform-admin} holds it.
   */
  PLATFORM_CHAT_MODERATE("platform.chat.moderate"),
  /**
   * IAM addition (user decision 2026-12-04, follow-up 5, option b): read-only access to the store saga workflow list,
   * detail, and dashboard section (store-api accepts this code or {@code platform.workflows.operate}). Resume and cancel
   * stay with {@code platform.workflows.operate}. Effective only with an enabled MFA factor. {@code platform-admin} holds it.
   */
  PLATFORM_WORKFLOWS_READ("platform.workflows.read");

  private final String code;

  PlatformPermission(String code) {
    this.code = code;
  }

  public String code() {
    return code;
  }

  public static Optional<PlatformPermission> fromCode(String code) {
    return Arrays.stream(values()).filter(each -> each.code.equals(code)).findFirst();
  }
}
