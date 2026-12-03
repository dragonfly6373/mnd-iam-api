package com.mnd.iam.domain.apikey.service;

import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.apikey.dto.ApiKeyType;
import com.mnd.iam.domain.apikey.dto.ApiKeyView;
import com.mnd.iam.domain.apikey.dto.CreatedApiKey;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.service.StepUpContract;
import com.mnd.iam.domain.rbac.dto.StorePermission;
import com.mnd.iam.domain.rbac.service.PermissionResolutionContract;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * {@link StoreApiKeyContract}. Order of checks: store permission ({@code 403}), then the step-up proof (consumed before the
 * change, in its transaction, so a failed change leaves the proof usable), then the key work in {@link ApiKeyContract}.
 *
 * <p>Logging: {@code NOTICE} on {@code audit.apikey.key} for a key created or revoked through a store permission (ids only);
 * {@code WARNING} for a missing permission; the step-up service logs its own rejections; no credential is logged.
 */
@Service
class StoreApiKeyService implements StoreApiKeyContract {

  private static final Logger log = LoggerFactory.getLogger(StoreApiKeyService.class);
  private static final Logger audit = AuditLoggers.get("apikey", "key");

  private final ApiKeyContract keys;
  private final PermissionResolutionContract permissions;
  private final StepUpContract stepUp;

  StoreApiKeyService(ApiKeyContract keys, PermissionResolutionContract permissions, StepUpContract stepUp) {
    this.keys = keys;
    this.permissions = permissions;
    this.stepUp = stepUp;
  }

  @Override
  @Transactional
  public CreatedApiKey createPublishable(String actorId, String storeId, String title, String stepUpProof) {
    requirePermission(actorId, storeId);
    stepUp.consume(actorId, StepUpAction.STORE_SETTINGS_CHANGE, StoreApiKeyContract.stepUpTarget(storeId), stepUpProof);
    CreatedApiKey created = keys.create(actorId, title, ApiKeyType.PUBLISHABLE);
    audit.info("store_key.created key={} store={} actor={}", created.id(), LogSafe.id(storeId), LogSafe.id(actorId));
    return created;
  }

  @Override
  @Transactional(readOnly = true)
  public List<ApiKeyView> listPublishable(String actorId, String storeId) {
    requirePermission(actorId, storeId);
    return keys.list(actorId).stream().filter(view -> view.type() == ApiKeyType.PUBLISHABLE).toList();
  }

  @Override
  @Transactional
  public ApiKeyView revokePublishable(String actorId, String storeId, String keyId, String stepUpProof) {
    requirePermission(actorId, storeId);
    boolean ownedPublishable = keys.list(actorId).stream()
        .anyMatch(view -> view.id().equals(keyId) && view.type() == ApiKeyType.PUBLISHABLE);
    if (!ownedPublishable) {
      log.info("apikey.store_revoke.rejected status=404 key={}", LogSafe.id(keyId));
      throw new ResourceNotFoundException("API key not found");
    }
    stepUp.consume(actorId, StepUpAction.STORE_SETTINGS_CHANGE, StoreApiKeyContract.stepUpTarget(storeId), stepUpProof);
    ApiKeyView revoked = keys.revoke(actorId, keyId);
    audit.info("store_key.revoked key={} store={} actor={}", revoked.id(), LogSafe.id(storeId), LogSafe.id(actorId));
    return revoked;
  }

  private void requirePermission(String actorId, String storeId) {
    boolean allowed = actorId != null && storeId != null
        && permissions.resolve(actorId).inStore(storeId).contains(StorePermission.STORE_API_KEYS_MANAGE.code());
    if (!allowed) {
      log.warn("apikey.store.denied status=403 store={} actor={}", LogSafe.id(storeId), LogSafe.id(actorId));
      throw new ForbiddenException("The store.api_keys.manage permission is required");
    }
  }
}
