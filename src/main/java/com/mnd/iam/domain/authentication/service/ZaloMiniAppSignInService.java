package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.domain.authentication.dto.ZaloExchangeResult;
import com.mnd.iam.domain.mfa.dto.ProviderPhoneOutcome;
import com.mnd.iam.domain.mfa.service.PhoneVerificationContract;
import com.mnd.iam.domain.authentication.service.ZaloMiniAppConfiguration.ZaloAdapters;
import com.mnd.iam.domain.authentication.service.ZaloSignInException.Reason;
import com.mnd.iam.domain.mfa.service.MfaStatusContract;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;

/**
 * ADR-006 D3-D7. The Zalo token is verified through the port; the verified user id goes through the same policy as
 * every federated sign-in ({@link FederatedSignInService}: exact match, self-registration only when enabled, a
 * deactivated identity never revived). An identity with an enabled TOTP factor is refused: MFA cannot be answered in a
 * token request, and it is never bypassed (D6).
 *
 * <p>Logging: {@code DEBUG} on entry; {@code WARNING} for a refused token, an MFA identity, or an unreachable Zalo (the
 * sign-in service logs its own refusals and the {@code NOTICE} success on {@code audit.authentication.login}). Neither
 * the token nor the Zalo user id is logged.
 */
@Service
class ZaloMiniAppSignInService implements ZaloMiniAppSignInContract {

  static final String PROVIDER = "zalo_mini_app";
  static final String ISSUER = "https://graph.zalo.me";

  private static final Logger log = LoggerFactory.getLogger(ZaloMiniAppSignInService.class);
  private static final Logger audit = AuditLoggers.get("authentication", "login");

  private final boolean enabled;
  private final ZaloIdentityVerifier verifier;
  private final FederatedSignInService signIn;
  private final MfaStatusContract mfa;
  private final ZaloPhoneResolver phoneResolver;
  private final PhoneVerificationContract phones;

  ZaloMiniAppSignInService(@Value("${iam.zalo-mini-app.enabled:false}") boolean enabled, ZaloAdapters adapters,
      FederatedSignInService signIn, MfaStatusContract mfa,
      PhoneVerificationContract phones) {
    this.phoneResolver = adapters.phone();
    this.phones = phones;
    this.enabled = enabled;
    this.verifier = adapters.verifier();
    this.signIn = signIn;
    this.mfa = mfa;
  }

  @Override
  public boolean available() {
    return enabled && verifier != null;
  }

  @Override
  public ZaloExchangeResult exchange(String zaloAccessToken, String phoneToken, String clientId) {
    log.debug("zalo.signin.begin");
    if (!available()) {
      log.info("zalo.signin.unavailable reason={}", enabled ? "noAdapter" : "disabled");
      throw new ZaloSignInException(Reason.UNAVAILABLE);
    }
    if (zaloAccessToken == null || zaloAccessToken.isBlank()) {
      throw new ZaloSignInException(Reason.INVALID_TOKEN);
    }
    String zaloUserId;
    try {
      zaloUserId = verifier.verify(zaloAccessToken);
    } catch (ZaloException e) {
      if (e.kind() == ZaloException.Kind.UNAVAILABLE) {
        log.warn("zalo.signin.unavailable reason=zaloUnreachable");
        throw new ZaloSignInException(Reason.UNAVAILABLE);
      }
      audit.warn("auth.login.failed provider={} reason=invalidZaloToken", PROVIDER);
      throw new ZaloSignInException(Reason.INVALID_TOKEN);
    }
    String phone = null;
    boolean withPhone = phoneToken != null && !phoneToken.isBlank();
    if (withPhone) {
      // Both Zalo calls finish before anything is written (ADR-049 D3).
      if (phoneResolver == null) {
        log.info("zalo.signin.unavailable reason=noPhoneAdapter");
        throw new ZaloSignInException(Reason.UNAVAILABLE);
      }
      try {
        phone = phones.normalizeMobile(phoneResolver.resolvePhone(zaloAccessToken, phoneToken));
      } catch (ZaloException e) {
        if (e.kind() == ZaloException.Kind.UNAVAILABLE) {
          log.warn("zalo.signin.unavailable reason=zaloUnreachable");
          throw new ZaloSignInException(Reason.UNAVAILABLE);
        }
        audit.warn("auth.login.failed provider={} reason=invalidPhoneToken", PROVIDER);
        throw new ZaloSignInException(Reason.INVALID_PHONE_TOKEN);
      } catch (BadRequestException notAMobile) {
        audit.warn("auth.login.failed provider={} reason=invalidPhoneToken", PROVIDER);
        throw new ZaloSignInException(Reason.INVALID_PHONE_TOKEN);
      }
    }
    OidcUser user;
    try {
      user = signIn.signIn(PROVIDER, zaloUserId, ISSUER, null, clientId);
    } catch (SignInRefusedException refused) {
      // FederatedSignInService has logged the reason on the audit logger.
      throw new ZaloSignInException(Reason.IDENTITY_REFUSED);
    }
    String identityId = user.getName();
    if (mfa.hasEnabledFactor(identityId)) {
      audit.warn("auth.login.failed provider={} reason=mfaRequired authIdentity={}", PROVIDER, identityId);
      throw new ZaloSignInException(Reason.MFA_REQUIRED);
    }
    if (!withPhone) {
      return new ZaloExchangeResult(identityId, false, false);
    }
    ProviderPhoneOutcome outcome = phones.recordProviderVerifiedAccountPhone(identityId, phone, PROVIDER);
    return new ZaloExchangeResult(identityId, true, outcome == ProviderPhoneOutcome.HELD_BY_OTHER);
  }
}
