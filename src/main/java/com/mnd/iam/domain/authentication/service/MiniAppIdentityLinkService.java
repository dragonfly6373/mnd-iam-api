package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.exception.ServiceUnavailableException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.authentication.service.ZaloMiniAppConfiguration.ZaloAdapters;
import com.mnd.iam.domain.identity.service.IdentityLinkContract;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import com.mnd.iam.domain.mfa.dto.StepUpProof;
import com.mnd.iam.domain.mfa.service.PhoneVerificationContract;
import com.mnd.iam.domain.mfa.service.StepUpContract;
import com.mnd.iam.domain.mfa.service.TrustedDeviceContract;
import com.mnd.iam.domain.rbac.service.RoleHolderContract;
import com.mnd.iam.domain.sso.dto.RevocationReason;
import com.mnd.iam.domain.sso.service.TokenRevocationContract;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * {@link MiniAppIdentityLinkContract}. Every Zalo call finishes before anything is written. The {@code IDENTITY_LINK}
 * proof exists only inside {@link #complete}: it is minted from the code sent to the linked account's phone and consumed
 * in the same transaction as the move, so it never reaches a client.
 *
 * <p>Logging: {@code NOTICE} on {@code audit.authentication.identity_link} for a completed link; refusals are {@code INFO}
 * with their reason (the OTP engine and the step-up service log wrong codes); tokens, subjects, and phones are never logged.
 */
@Service
class MiniAppIdentityLinkService implements MiniAppIdentityLinkContract {

  private static final Logger log = LoggerFactory.getLogger(MiniAppIdentityLinkService.class);
  private static final Logger audit = AuditLoggers.get("authentication", "identity_link");

  private final boolean enabled;
  private final ZaloIdentityVerifier verifier;
  private final ZaloPhoneResolver phoneResolver;
  private final IdentityLinkContract identities;
  private final RoleHolderContract roleHolders;
  private final PhoneVerificationContract phones;
  private final StepUpContract stepUp;
  private final TrustedDeviceContract devices;
  private final TokenRevocationContract revocation;
  private final TransactionTemplate transactions;

  MiniAppIdentityLinkService(@Value("${iam.zalo-mini-app.enabled:false}") boolean enabled, ZaloAdapters adapters,
      IdentityLinkContract identities, RoleHolderContract roleHolders, PhoneVerificationContract phones,
      StepUpContract stepUp, TrustedDeviceContract devices, TokenRevocationContract revocation,
      PlatformTransactionManager transactionManager) {
    this.enabled = enabled;
    this.verifier = adapters.verifier();
    this.phoneResolver = adapters.phone();
    this.identities = identities;
    this.roleHolders = roleHolders;
    this.phones = phones;
    this.stepUp = stepUp;
    this.devices = devices;
    this.revocation = revocation;
    this.transactions = new TransactionTemplate(transactionManager);
  }

  @Override
  public StepUpOtpRequest request(String callerId, String zaloAccessToken, String phoneToken) {
    log.debug("authentication.identityLink.request.start identity={}", LogSafe.id(callerId));
    if (!enabled || verifier == null || phoneResolver == null) {
      log.info("authentication.identityLink.unavailable reason={}", enabled ? "noAdapter" : "disabled");
      throw new ServiceUnavailableException("identityLinkUnavailable");
    }
    if (blank(zaloAccessToken) || blank(phoneToken)) {
      throw new BadRequestException("zaloAccessToken and phoneToken are required");
    }
    requireLinkable(callerId);

    String phone;
    try {
      String zaloUser = verifier.verify(zaloAccessToken);
      if (!identities.activeSubject(callerId, ZaloMiniAppSignInService.PROVIDER).map(zaloUser::equals).orElse(false)) {
        audit.warn("identity_link.rejected identity={} reason=foreignZaloToken", LogSafe.id(callerId));
        throw new ForbiddenException("The Zalo token does not belong to this account");
      }
      phone = phones.normalizeMobile(phoneResolver.resolvePhone(zaloAccessToken, phoneToken));
    } catch (ZaloException e) {
      if (e.kind() == ZaloException.Kind.UNAVAILABLE) {
        log.warn("authentication.identityLink.unavailable reason=zaloUnreachable");
        throw new ServiceUnavailableException("identityLinkUnavailable");
      }
      audit.warn("identity_link.rejected identity={} reason=invalidPhoneToken", LogSafe.id(callerId));
      throw new BadRequestException("invalidPhoneToken");
    } catch (BadRequestException notAMobile) {
      audit.warn("identity_link.rejected identity={} reason=invalidPhoneToken", LogSafe.id(callerId));
      throw new BadRequestException("invalidPhoneToken");
    }

    String holder = phones.findAccountPhoneHolder(phone, callerId).orElseThrow(() -> refused("noPhoneHolder"));
    if (identities.activeProviders(holder).contains(ZaloMiniAppSignInService.PROVIDER)) {
      throw refused("targetHasZalo");
    }
    StepUpOtpRequest sent = stepUp.requestOtpToHolderOfLinkedPhone(callerId, holder);
    log.info("authentication.identityLink.requested identity={} challenge={}", LogSafe.id(callerId), sent.challengeId());
    return sent;
  }

  @Override
  public String complete(String callerId, String challengeId, String code) {
    log.debug("authentication.identityLink.complete.start identity={}", LogSafe.id(callerId));
    StepUpProof proof = stepUp.completeOtpOfLinkedPhone(callerId, challengeId, code);
    String holder = proof.targetRef();
    transactions.executeWithoutResult(status -> {
      stepUp.consume(callerId, StepUpAction.IDENTITY_LINK, holder, proof.stepUpToken());
      requireLinkable(callerId);
      identities.moveMiniAppBinding(callerId, holder);
      phones.releaseAccountPhones(callerId);
      devices.revokeAll(callerId, "identityLinked");
      revocation.revokeAllForIdentity(callerId, RevocationReason.IDENTITY_LINKED);
    });
    audit.info("identity_link.completed from={} to={}", LogSafe.id(callerId), LogSafe.id(holder));
    return holder;
  }

  private void requireLinkable(String callerId) {
    List<String> providers = identities.activeProviders(callerId);
    if (providers.size() != 1 || !ZaloMiniAppSignInService.PROVIDER.equals(providers.get(0))) {
      throw refused("notAZaloOnlyIdentity");
    }
    if (roleHolders.holdsAnyRole(callerId)) {
      throw refused("holdsRole");
    }
  }

  private static ConflictException refused(String reason) {
    log.info("authentication.identityLink.rejected status=409 reason={}", reason);
    return new ConflictException(reason);
  }

  private static boolean blank(String value) {
    return value == null || value.isBlank() || value.length() > 4096;
  }
}
