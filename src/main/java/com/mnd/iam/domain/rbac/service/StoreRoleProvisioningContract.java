package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.domain.rbac.dto.StoreDirectoryPushResponse;
import com.mnd.iam.domain.rbac.dto.StoreRoleProvisioningResult;
import com.mnd.iam.domain.rbac.dto.StoreStatus;
import java.time.OffsetDateTime;

/**
 * Gives a store its default roles and its first owner (store-api ADR-028 §3.4). Called by
 * store-api when it creates a store (through the machine endpoint of E03-T06/E03-T08), and the
 * same request registers the store as active in the store directory (ADR-003 D6).
 */
public interface StoreRoleProvisioningContract {

  /**
   * In one transaction: records the store as active at {@code storeChangedAt} (ADR-003 D3 ordering,
   * D7 clock guard), checks the owner identity, creates the missing default roles, and grants
   * {@code owner} to the identity. Idempotent: {@code owner} is granted only while the store has no
   * active holder of {@code store.roles.manage}, so a re-run never re-grants a role an owner revoked.
   *
   * @throws com.mnd.iam.common.exception.BadRequestException ({@code 400}) for an invalid store id
   *     or time (see {@link StoreDirectoryContract#applyChange})
   * @throws com.mnd.iam.common.exception.ResourceNotFoundException ({@code 404}) when a newer
   *     directory change keeps the store deactivated, or for an unknown or deleted identity
   */
  StoreRoleProvisioningResult provisionDefaultRoles(
      String storeId, String ownerAuthIdentityId, OffsetDateTime storeChangedAt);

  /**
   * The store push of store-api with an optional owner (user decision 2026-12-03, Q14 = B), in one transaction:
   * applies the directory change; when {@code ownerAuthIdentityId} is given, the status is {@code ACTIVE}, and
   * the store is still active afterwards, provisions the default roles and grants the owner as
   * {@link #provisionDefaultRoles} does (re-pushes never re-grant; a different owner in a later push changes
   * nothing). An owner sent with {@code DEACTIVATED}, or for a store a newer change keeps deactivated, is ignored.
   *
   * @throws com.mnd.iam.common.exception.ResourceNotFoundException ({@code 404}) for an unknown or deleted
   *     owner identity; the whole push is rolled back, so the sender retries
   */
  StoreDirectoryPushResponse push(
      String storeId, StoreStatus status, OffsetDateTime changedAt, String ownerAuthIdentityId);
}
