package com.mnd.iam.domain.apikey.service;

import com.mnd.iam.domain.apikey.dto.ApiKeyView;
import com.mnd.iam.domain.apikey.dto.CreatedApiKey;
import java.util.List;

/**
 * Publishable-key management by a person who holds {@code store.api_keys.manage} in a store (store-api ADR-038 D8,
 * E05-T03). A store permission never creates, lists, or revokes a secret key. Creating and revoking need a step-up
 * proof ({@code STORE_SETTINGS_CHANGE}, target {@code api-keys:<storeId>}; confirmed by user decision 2026-12-03, see the E05-T03 brief) that is
 * consumed in the same transaction as the change. Keys are owned by their creator, as everywhere in this domain.
 */
public interface StoreApiKeyContract {

  /** Step-up target for a store: {@code api-keys:<storeId>}. */
  static String stepUpTarget(String storeId) {
    return "api-keys:" + storeId;
  }

  /**
   * Creates a publishable key owned by the actor.
   *
   * @throws com.mnd.iam.common.exception.ForbiddenException ({@code 403}) without the store permission, or for a bad proof
   */
  CreatedApiKey createPublishable(String actorId, String storeId, String title, String stepUpProof);

  /** The actor's own publishable keys (redacted); {@code 403} without the store permission. */
  List<ApiKeyView> listPublishable(String actorId, String storeId);

  /**
   * Revokes a publishable key the actor created.
   *
   * @throws com.mnd.iam.common.exception.ForbiddenException ({@code 403}) without the store permission, or for a bad proof
   * @throws com.mnd.iam.common.exception.ResourceNotFoundException ({@code 404}) for an unknown, foreign, or secret key
   */
  ApiKeyView revokePublishable(String actorId, String storeId, String keyId, String stepUpProof);
}
