package com.mnd.iam.domain.sso.service;

import java.util.Map;

/**
 * The claims of an access token issued for a signed-in person (E03-T05; contract in
 * {@code .rules/docs/02-2_SAD_Token_Claims.md}).
 */
public interface TokenClaimsContract {

  /** The request parameter that names the active store on an authorization or refresh request. */
  String STORE_PARAMETER = "store_id";

  /** Version of the claims contract (.rules/docs/02-2_SAD_Token_Claims.md). */
  int CLAIMS_VERSION = 1;

  /**
   * The custom claims for one identity and an optional requested active store. With no request, the only store
   * the identity holds permissions in becomes active; with several, none does.
   *
   * @throws InvalidActiveStoreException when the requested store is malformed or the identity holds no permission in it
   */
  Map<String, Object> accessTokenClaims(String authIdentityId, String requestedStoreId, boolean mfaSession);

  /** A session without the MFA step (ADR-004 D3, D4). */
  default Map<String, Object> accessTokenClaims(String authIdentityId, String requestedStoreId) {
    return accessTokenClaims(authIdentityId, requestedStoreId, false);
  }

  /** {@code acr} of a session that passed only the federated sign-in (ADR-004 D3). */
  String ACR_FEDERATED = "urn:mnd:iam:acr:fed";

  /** {@code acr} of a session that also passed the TOTP or recovery-code step. */
  String ACR_MFA = "urn:mnd:iam:acr:mfa";
}
