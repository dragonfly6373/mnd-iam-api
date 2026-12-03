package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.domain.authentication.dto.ZaloLocation;
import java.math.BigDecimal;

/**
 * The development and test adapter (ADR-006 D3): no network. An access token {@code dev-zalo:<id>} verifies as user
 * {@code <id>}; a phone token {@code dev-phone:<number>} resolves to that number; a location token {@code dev-loc:<lat>,<lng>} resolves to those coordinates; anything else is refused;
 * {@code dev-zalo-down} / {@code dev-loc-down} simulate an unreachable Zalo. Exists only with
 * {@code iam.zalo-mini-app.dev-stub.enabled=true} and never with {@code prod}.
 */
public final class DevZaloAdapter implements ZaloIdentityVerifier, ZaloLocationResolver, ZaloPhoneResolver {

  @Override
  public String resolvePhone(String accessToken, String phoneToken) {
    verify(accessToken);
    if ("dev-phone-down".equals(phoneToken)) {
      throw new ZaloException(ZaloException.Kind.UNAVAILABLE, "dev adapter: Zalo is down");
    }
    if (phoneToken != null && phoneToken.startsWith("dev-phone:") && phoneToken.length() > "dev-phone:".length()) {
      return phoneToken.substring("dev-phone:".length());
    }
    throw new ZaloException(ZaloException.Kind.REFUSED, "dev adapter: not a dev phone token");
  }

  @Override
  public String verify(String accessToken) {
    if ("dev-zalo-down".equals(accessToken)) {
      throw new ZaloException(ZaloException.Kind.UNAVAILABLE, "dev adapter: Zalo is down");
    }
    if (accessToken != null && accessToken.startsWith("dev-zalo:") && accessToken.length() > "dev-zalo:".length()) {
      return accessToken.substring("dev-zalo:".length());
    }
    throw new ZaloException(ZaloException.Kind.REFUSED, "dev adapter: not a dev token");
  }

  @Override
  public ZaloLocation resolve(String accessToken, String locationToken) {
    verify(accessToken);
    if ("dev-loc-down".equals(locationToken)) {
      throw new ZaloException(ZaloException.Kind.UNAVAILABLE, "dev adapter: Zalo is down");
    }
    if (locationToken != null && locationToken.startsWith("dev-loc:")) {
      String[] parts = locationToken.substring("dev-loc:".length()).split(",");
      try {
        if (parts.length == 2) {
          BigDecimal lat = new BigDecimal(parts[0].trim());
          BigDecimal lng = new BigDecimal(parts[1].trim());
          if (lat.abs().compareTo(BigDecimal.valueOf(90)) <= 0 && lng.abs().compareTo(BigDecimal.valueOf(180)) <= 0) {
            return new ZaloLocation(lat, lng);
          }
        }
      } catch (NumberFormatException ignored) {
        // falls through to the refusal
      }
    }
    throw new ZaloException(ZaloException.Kind.REFUSED, "dev adapter: not a dev location token");
  }
}
