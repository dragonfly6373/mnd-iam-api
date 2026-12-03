package com.mnd.iam.domain.authentication.service;

/**
 * Port: verifies a Zalo Mini App user access token with Zalo (ADR-006 D3). Zalo is not an mnd service (ADR-003 D0).
 * Adapters: the Graph API one (needs the Mini App's secret key, host-only) and the dev one.
 */
public interface ZaloIdentityVerifier {

  /**
   * @return the app-scoped Zalo user id taken from Zalo's answer only (never from the client)
   * @throws ZaloException {@code REFUSED} when Zalo does not accept the token, {@code UNAVAILABLE} when Zalo cannot be
   *     reached or answers something unusable
   */
  String verify(String accessToken);
}
