package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.domain.authentication.dto.ZaloExchangeResult;

/** Zalo Mini App sign-in for the token endpoint's exchange (ADR-006). */
public interface ZaloMiniAppSignInContract {

  /**
   * Verifies a Mini App access token with Zalo and resolves the identity (provider {@code zalo_mini_app}).
   *
   * @return the IAM identity id
   * @throws ZaloSignInException when the sign-in is refused or cannot be completed
   */
  default String signIn(String zaloAccessToken, String clientId) {
    return exchange(zaloAccessToken, null, clientId).identityId();
  }

  /**
   * {@link #signIn} plus the optional Mini App phone token (store-api ADR-049 D3; user decision 2026-12-03, Q15): Zalo
   * is called for the token and the phone before anything is written; the phone, already verified by Zalo, is recorded as
   * the identity's verified account phone without an SMS code unless the identity has another one or another account
   * holds it ({@code accountLinkAvailable}). A {@code null} or blank phone token means none.
   *
   * @param clientId the Mini App client the token request came from; an unknown person is registered only when that client allows
   *     self-registration (user decision 2026-12-04 (cutover Q2)) and the master switch is on
   * @throws ZaloSignInException {@code INVALID_PHONE_TOKEN} when Zalo refuses the phone token or the number is not a
   *     Vietnamese mobile
   */
  ZaloExchangeResult exchange(String zaloAccessToken, String phoneToken, String clientId);

  /** Whether the exchange is switched on and has an adapter. */
  boolean available();
}
