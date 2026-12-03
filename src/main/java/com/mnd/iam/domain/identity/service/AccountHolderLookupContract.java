package com.mnd.iam.domain.identity.service;

import java.util.List;

/**
 * The active account holders behind an auth identity, for the {@code account_holder} access-token claim
 * (user decision 2026-12-03, Q23 = A; {@code .rules/docs/02-2_SAD_Token_Claims.md} §9).
 */
@FunctionalInterface
public interface AccountHolderLookupContract {

  /**
   * Ids of the active account holders whose {@code (provider_id, external_id)} equals one of the identity's
   * active provider identities ({@code provider}, {@code entity_id}), sorted and without duplicates; empty when
   * there is none. Read-only. Provider subjects are never logged.
   */
  List<String> activeAccountHolderIds(String authIdentityId);
}
