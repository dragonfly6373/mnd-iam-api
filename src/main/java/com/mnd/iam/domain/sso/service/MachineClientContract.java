package com.mnd.iam.domain.sso.service;

import com.mnd.iam.domain.sso.dto.MachineClientCredentials;
import java.util.Set;

/**
 * Operator provisioning of machine clients (E03-T06, charter OD5-A): client-credentials clients for downstream
 * services and for POS terminals bound to one store. This is an internal contract with no authorization of its own:
 * its callers (a runbook command now, the platform-permission route of E03-T08 later) decide who may call it.
 * {@code actor} is the operator's label for the audit line (an identity id, or a runbook name).
 */
public interface MachineClientContract {

  /** Client setting naming the kind: {@code service} or {@code pos}. */
  String KIND_SETTING = "iam.kind";
  /** Client setting with the store a POS client is bound to. */
  String STORE_SETTING = "iam.store-id";
  String KIND_SERVICE = "service";
  String KIND_POS = "pos";
  String KIND_MINI_APP = "mini_app";

  /** The scope the store-api machine client uses for {@code PUT /system/store-directory/{storeId}} (ADR-003 D5). */
  String SCOPE_STORE_DIRECTORY_WRITE = "iam.store_directory.write";

  /** The scope a downstream service uses for {@code POST /system/step-up/consume} (E04-T05, plan P4-A; confirmed by user decision 2026-12-03: name). */
  String SCOPE_STEP_UP_CONSUME = "iam.step_up.consume";

  /** The scope a downstream service uses for {@code POST /system/phone-verification/lookup} (E04-T03; confirmed by user decision 2026-12-03: name). */
  String SCOPE_PHONE_VERIFICATION_READ = "iam.phone_verification.read";

  /** The scope a downstream service uses for {@code POST /system/zalo-mini-app/location} (E03-T11, ADR-006 D9; confirmed by user decision 2026-12-04 (I3): route and scope names). */
  String SCOPE_ZALO_LOCATION_RESOLVE = "iam.zalo_location.resolve";

  /** The scope a downstream service uses for {@code /system/api-keys/**} (E05-T02, plan P5-A; confirmed by user decision 2026-12-03: name). */
  String SCOPE_API_KEY_INTROSPECT = "iam.api_keys.introspect";

  /**
   * Registers a service client (grant {@code client_credentials}, scopes as given).
   *
   * @throws com.mnd.iam.common.exception.BadRequestException for a malformed id or no scope
   * @throws com.mnd.iam.common.exception.ConflictException when the client id exists
   */
  MachineClientCredentials registerServiceClient(String actor, String clientId, Set<String> scopes);

  /**
   * Registers a POS terminal client bound to {@code storeId}: its tokens carry that store and no other, whatever
   * the token request says.
   *
   * @throws com.mnd.iam.common.exception.ResourceNotFoundException when the store is not an active store
   */
  MachineClientCredentials registerPosClient(String actor, String clientId, String storeId);

  /**
   * Registers the public client of a Zalo Mini App (ADR-006 D2): authentication method {@code none}, grant
   * {@code token-exchange} only, 15-minute access tokens, no refresh token. The Zalo token is its credential.
   *
   * @throws com.mnd.iam.common.exception.BadRequestException for a malformed id
   * @throws com.mnd.iam.common.exception.ConflictException when the client id exists
   */
  void registerMiniAppClient(String actor, String clientId);

  /** Replaces the secret of a machine client; the old secret stops working at once. {@code 404} for any other client. */
  MachineClientCredentials rotateSecret(String actor, String clientId);
}
