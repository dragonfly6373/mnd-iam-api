package com.mnd.iam.domain.rbac.dto;

import java.util.Arrays;
import java.util.Optional;

/**
 * The code-defined store permission catalog (store-api ADR-028 §3.1, ADR-038 D4), copied from
 * store-api {@code StorePermission} at {@code d2e6085} and refreshed to 28 codes on 2026-12-02 (E02-T05, see the fixture header). Consumers check these codes, never role ids.
 *
 * <p>Codes are append-only and must stay equal to the source's: {@code StorePermissionParityTest}
 * compares them with {@code src/test/resources/rbac/store-permissions.txt}. Removing or renaming a
 * code needs a forward migration that rewrites stored {@code store_role_permission} rows, because
 * an unknown stored code fails startup. ADR and task numbers in the comments are store-api's.
 */
public enum StorePermission {
  STORE_ROLES_MANAGE("store.roles.manage"),
  STORE_ROLES_GRANT("store.roles.grant"),
  CUSTOMER_GROUPS_MANAGE("customer.groups.manage"),
  FULFILLMENT_WAREHOUSE("fulfillment.warehouse"),
  FULFILLMENT_SELF_DELIVERY("fulfillment.self_delivery"),
  FULFILLMENT_RISK_CLEARANCE("fulfillment.risk_clearance"),
  /** ADR-034 D6 (E02-T14): hide or restore reviews of the store's products. */
  FEEDBACK_MODERATE("feedback.moderate"),
  /** ADR-035 (E02-T16): create, publish, and close the store's surveys and read their results. */
  FEEDBACK_SURVEYS_MANAGE("feedback.surveys.manage"),
  /** ADR-035 (E02-T16): read the store's ideas, reply, change status, and mark ideas public. */
  FEEDBACK_IDEAS_MANAGE("feedback.ideas.manage"),
  /** ADR-038 D9 (E07-T11): capture and refund payments of the store's collections. */
  PAYMENT_MANAGE("payment.manage"),
  /**
   * ADR-038 D4 (E07-T12): read the store's payment collections, sessions, payments, captures, and
   * refunds. Separate from {@code payment.manage}, which does not imply it (decision D2).
   */
  PAYMENT_READ("payment.read"),
  /**
   * ADR-038 D4/D5 (E03-T10): change the store's settings (supported currencies and locales,
   * default currency and region, reservation policy). Each change also needs a
   * {@code STORE_SETTINGS_CHANGE} step-up proof (ADR-029 D4). Reading settings needs only
   * membership of the store.
   */
  STORE_SETTINGS_MANAGE("store.settings.manage"),
  /**
   * ADR-038 D4 (E08-T06-A): list the store's orders and read their detail and change history.
   * Contact fields on the order snapshot also need {@link #CUSTOMER_CONTACT_READ} (OD3).
   */
  ORDER_READ("order.read"),
  /**
   * ADR-038 D4/D7 (first enforced by E08-T06-A OD3): see full contact data (email, phones,
   * street lines, postal code). Each such view is audited at {@code NOTICE}. E06-T12 applies the
   * same code to the customer resource.
   */
  CUSTOMER_CONTACT_READ("customer.contact.read"),
  /**
   * ADR-038 D4/D6 (E03-T11): create and configure sales channels and their stock-location links.
   * Sales channels are shared across stores, so a write changes the channel for every store; the
   * holder's store is only the acting context. Defaults grant it to {@code owner} only.
   */
  STORE_SALES_CHANNELS_MANAGE("store.sales_channels.manage"),
  /**
   * ADR-038 D4/D6 (E04-T08): read the shared catalog in every status (draft, proposed, published,
   * rejected), including inactive and internal categories. {@link #CATALOG_MANAGE} does not imply
   * it (OD2).
   */
  CATALOG_READ("catalog.read"),
  /**
   * ADR-038 D4/D6 (E04-T08): create, change, and delete products, variants, categories, and
   * collections. The catalog is shared across stores, so a write changes it for every store; the
   * holder's store is only the acting context. Defaults grant it to {@code owner} only.
   */
  CATALOG_MANAGE("catalog.manage"),
  /**
   * ADR-038 D4/D6 (E04-T09): read the shared inventory (stock locations, inventory items, levels,
   * adjustment history) and the path store's reservations. {@link #INVENTORY_MANAGE} does not
   * imply it (OD3-A). Defaults grant it to {@code owner}, {@code manager}, and {@code warehouse}.
   */
  INVENTORY_READ("inventory.read"),
  /**
   * ADR-038 D4/D6 (E04-T09): create and change inventory items, levels, stock adjustments,
   * variant inventory requirements, and stock locations. Inventory is shared across stores, so a
   * write changes it for every store; the holder's store is only the acting context. Defaults
   * grant it to {@code owner} only.
   */
  INVENTORY_MANAGE("inventory.manage"),
  /**
   * ADR-038 D4/D7 (E06-T12): list, search, and read the customers related to the store (an order
   * in the store or a membership in one of its groups). Fields beyond the D7 base set follow the
   * store's customer field policy; contact fields also need {@link #CUSTOMER_CONTACT_READ}.
   */
  CUSTOMER_READ("customer.read"),
  /** Booking module (store-api ADR-043, E02-T17): read the store's bookings, slots, and capacity. */
  BOOKING_READ("booking.read"),
  /** Booking module (ADR-043): create and change the store's bookable services, slots, and bookings. */
  BOOKING_MANAGE("booking.manage"),
  /** Local market (ADR-047, E02-T18): read the stall and cluster data the store's stalls can see. */
  LOCALMARKET_READ("localmarket.read"),
  /** Local market (ADR-047): manage the store's stalls and their listings. */
  LOCALMARKET_MANAGE("localmarket.manage"),
  /**
   * ADR-052 D3 (E02-T22): write prices and price lists. Prices are shared across stores, so a write
   * changes them for every store; defaults grant it to {@code owner} only.
   */
  PRICING_MANAGE("pricing.manage"),
  /** ADR-038 (E02-T19 area): act on orders (not only read them). Defaults grant it to {@code owner} and {@code manager}. */
  ORDER_MANAGE("order.manage"),
  /**
   * ADR-038 D4, D6, D8 (E02-T19): manage publishable API keys and their sales-channel links from the
   * store's staff routes. Never reaches a secret key (D8). Defaults grant it to {@code owner} only.
   */
  STORE_API_KEYS_MANAGE("store.api_keys.manage"),
  /** Promotions (store-api E02-T20 area): manage promotions and campaigns. Defaults grant it to {@code owner} only. */
  PROMOTION_MANAGE("promotion.manage");


  private final String code;

  StorePermission(String code) {
    this.code = code;
  }

  /** The stored and wire value. */
  public String code() {
    return code;
  }

  /** The permission with exactly this code; empty for a null, blank, or unknown code. */
  public static Optional<StorePermission> fromCode(String code) {
    if (code == null) {
      return Optional.empty();
    }
    return Arrays.stream(values()).filter(each -> each.code.equals(code)).findFirst();
  }
}
