package com.mnd.iam.domain.authentication.service;

/** Zalo Mini App sign-in for the token endpoint's exchange (ADR-006). */
public interface ZaloMiniAppSignInContract {

  /**
   * Verifies a Mini App access token with Zalo and resolves the identity (provider {@code zalo_mini_app}).
   *
   * @return the IAM identity id
   * @throws ZaloSignInException when the sign-in is refused or cannot be completed
   */
  String signIn(String zaloAccessToken);

  /** Whether the exchange is switched on and has an adapter. */
  boolean available();
}
