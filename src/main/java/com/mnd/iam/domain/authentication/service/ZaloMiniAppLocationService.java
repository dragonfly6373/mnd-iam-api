package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.domain.authentication.dto.ZaloLocation;
import com.mnd.iam.domain.authentication.service.ZaloMiniAppConfiguration.ZaloAdapters;
import com.mnd.iam.domain.authentication.service.ZaloSignInException.Reason;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Logging (ADR-054 D5, D7): {@code DEBUG} on entry; {@code INFO} for a refused token (it often expires on an ordinary
 * client; the log carries no token); {@code WARNING} for an unreachable Zalo; {@code INFO reason=disabled} when off. The
 * tokens and coordinates never appear in a log line.
 */
@Service
class ZaloMiniAppLocationService implements ZaloMiniAppLocationContract {

  private static final Logger log = LoggerFactory.getLogger(ZaloMiniAppLocationService.class);

  private final boolean enabled;
  private final ZaloLocationResolver resolver;

  ZaloMiniAppLocationService(@Value("${iam.zalo-mini-app.enabled:false}") boolean enabled, ZaloAdapters adapters) {
    this.enabled = enabled;
    this.resolver = adapters.location();
  }

  @Override
  public ZaloLocation resolveLocation(String zaloAccessToken, String locationToken) {
    log.debug("zalo.location.begin");
    if (!enabled || resolver == null) {
      log.info("zalo.location.unavailable reason={}", enabled ? "noAdapter" : "disabled");
      throw new ZaloSignInException(Reason.UNAVAILABLE);
    }
    if (zaloAccessToken == null || zaloAccessToken.isBlank() || locationToken == null || locationToken.isBlank()) {
      throw new ZaloSignInException(Reason.INVALID_TOKEN);
    }
    try {
      ZaloLocation location = resolver.resolve(zaloAccessToken, locationToken);
      log.info("zalo.location.resolved");
      return location;
    } catch (ZaloException e) {
      if (e.kind() == ZaloException.Kind.UNAVAILABLE) {
        log.warn("zalo.location.unavailable reason=zaloUnreachable");
        throw new ZaloSignInException(Reason.UNAVAILABLE);
      }
      log.info("zalo.location.refused");
      throw new ZaloSignInException(Reason.INVALID_TOKEN);
    }
  }
}
