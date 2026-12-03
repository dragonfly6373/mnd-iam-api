package com.mnd.iam.domain.sso.service;

import com.mnd.iam.domain.sso.dto.MachineClientCredentials;
import java.util.Set;

/**
 * Restricted platform route to {@link MachineClientContract} (user decision 2026-12-03, Q20): every call needs the acting
 * identity to hold {@code platform.iam.clients.manage} effectively ({@code 403}) and a fresh {@code PLATFORM_ROLE_CHANGE}
 * step-up proof bound to {@link #stepUpTarget} ({@code 403 STEP_UP_REQUIRED}); the proof is consumed in the same
 * transaction as the change. The client secret is returned once and never logged.
 */
public interface MachineClientAdministrationContract {

  /** The scopes a platform operator may grant a service client (the ones this service's routes define). */
  Set<String> GRANTABLE_SCOPES = Set.of(MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE,
      MachineClientContract.SCOPE_STEP_UP_CONSUME, MachineClientContract.SCOPE_PHONE_VERIFICATION_READ,
      MachineClientContract.SCOPE_ZALO_LOCATION_RESOLVE, MachineClientContract.SCOPE_API_KEY_INTROSPECT);

  MachineClientCredentials registerServiceClient(String actorId, String clientId, Set<String> scopes, String stepUpProof);

  MachineClientCredentials registerPosClient(String actorId, String clientId, String storeId, String stepUpProof);

  void registerMiniAppClient(String actorId, String clientId, String stepUpProof);

  MachineClientCredentials rotateSecret(String actorId, String clientId, String stepUpProof);

  /** The step-up target a change to {@code clientId} binds. */
  static String stepUpTarget(String clientId) {
    return "client:" + clientId;
  }
}
