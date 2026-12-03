package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.domain.authentication.dto.ZaloLocation;

/** Port: exchanges a Mini App access token and a location token for transient coordinates (ADR-054, ADR-006 D9). */
public interface ZaloLocationResolver {

  /** @throws ZaloException {@code REFUSED} for a token Zalo rejects or coordinates out of range, {@code UNAVAILABLE} otherwise */
  ZaloLocation resolve(String accessToken, String locationToken);
}
