package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.domain.authentication.dto.ZaloLocation;

/** ADR-054 / ADR-006 D9: coordinates of a Mini App user for one query; nothing is stored, cached, or logged. */
public interface ZaloMiniAppLocationContract {

  /**
   * @throws ZaloSignInException {@code INVALID_TOKEN} when Zalo refuses a token or the coordinates are unusable,
   *     {@code UNAVAILABLE} when the feature is off, has no adapter, or Zalo cannot be reached
   */
  ZaloLocation resolveLocation(String zaloAccessToken, String locationToken);
}
