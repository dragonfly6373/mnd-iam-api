package com.mnd.iam.domain.authentication.service;

/**
 * Port: exchanges a Mini App access token and the single-use phone token ({@code getPhoneNumber}) for the user's phone
 * number, server-side (store-api ADR-049 D3, ADR-006 D8). The number is returned as Zalo sends it ({@code 84…}).
 */
public interface ZaloPhoneResolver {

  /** @throws ZaloException {@code REFUSED} for an expired, reused, or invalid token, {@code UNAVAILABLE} otherwise */
  String resolvePhone(String accessToken, String phoneToken);
}
