package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.common.api.ApiErrorCode;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.mfa.dto.IssuedOtpChallenge;
import com.mnd.iam.domain.mfa.dto.OtpPurpose;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import com.mnd.iam.domain.mfa.dto.VerifiedOtpChallenge;
import com.mnd.iam.domain.mfa.repository.AuthVerificationRepository;
import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.service.PermissionResolutionContract;
import com.mnd.iam.domain.sso.dto.RevocationReason;
import com.mnd.iam.domain.sso.service.TokenRevocationContract;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * {@link MfaResetContract} (E04-T06, user decision 2026-12-03, Q18). The self-service code is an OTP-engine challenge of
 * purpose {@code STEP_UP} whose binding carries {@code mfaReset} instead of an action, so {@link StepUpService} refuses it
 * as a proof and this service refuses a step-up challenge. Every reset is {@code NOTICE} on {@code audit.mfa.factor};
 * every refusal is {@code WARNING}. Codes, proofs, and the phone are never logged (the phone only masked).
 */
@Service
class MfaResetService implements MfaResetContract {

  static final String BINDING_RESET = "mfaReset";

  private static final Logger log = LoggerFactory.getLogger(MfaResetService.class);
  private static final Logger audit = AuditLoggers.get("mfa", "factor");

  private final OtpChallengeContract otp;
  private final AuthVerificationRepository verifications;
  private final MfaStatusContract status;
  private final TotpContract totp;
  private final TrustedDeviceContract devices;
  private final TokenRevocationContract revocation;
  private final StepUpContract stepUp;
  private final PermissionResolutionContract permissions;
  private final TransactionTemplate transactions;

  MfaResetService(OtpChallengeContract otp, AuthVerificationRepository verifications, MfaStatusContract status,
      TotpContract totp, TrustedDeviceContract devices, TokenRevocationContract revocation, StepUpContract stepUp,
      PermissionResolutionContract permissions, PlatformTransactionManager transactionManager) {
    this.otp = otp;
    this.verifications = verifications;
    this.status = status;
    this.totp = totp;
    this.devices = devices;
    this.revocation = revocation;
    this.stepUp = stepUp;
    this.permissions = permissions;
    this.transactions = new TransactionTemplate(transactionManager);
  }

  @Override
  public StepUpOtpRequest requestSelfServiceCode(String authIdentityId) {
    log.debug("mfa.reset.request.start identity={}", LogSafe.id(authIdentityId));
    if (!status.hasEnabledFactor(authIdentityId)) {
      log.info("mfa.reset.rejected status=409 reason=noFactor identity={}", LogSafe.id(authIdentityId));
      throw new ConflictException("No authenticator app is enabled");
    }
    String phone = verifiedAccountPhone(authIdentityId).orElseThrow(() -> {
      log.info("mfa.reset.rejected status=409 reason=noVerifiedPhone identity={}", LogSafe.id(authIdentityId));
      return new ConflictException("No verified account phone. Ask platform support to reset the authenticator");
    });
    IssuedOtpChallenge issued = otp.issue(authIdentityId, OtpPurpose.STEP_UP, phone, Map.of(BINDING_RESET, "true"));
    log.info("mfa.reset.requested identity={} challenge={}", LogSafe.id(authIdentityId), issued.id());
    return new StepUpOtpRequest(issued.id(), StepUpService.mask(phone), issued.expiresAt());
  }

  @Override
  public void completeSelfService(String authIdentityId, String challengeId, String code) {
    // The code check commits on its own, so a wrong code's attempt count survives the failure.
    VerifiedOtpChallenge verified = otp.verify(authIdentityId, challengeId, OtpPurpose.STEP_UP, code);
    if (!"true".equals(verified.binding().get(BINDING_RESET))) {
      audit.warn("mfa.reset.rejected identity={} reason=wrongChallengePurpose", LogSafe.id(authIdentityId));
      throw new ForbiddenException(ApiErrorCode.STEP_UP_REQUIRED, "A valid verification is required");
    }
    transactions.executeWithoutResult(tx -> {
      if (!verifiedAccountPhone(authIdentityId).map(verified.phoneE164()::equals).orElse(false)) {
        audit.warn("mfa.reset.rejected identity={} reason=accountPhoneChanged", LogSafe.id(authIdentityId));
        throw new ConflictException("The account phone has changed");
      }
      boolean removed = totp.removeFactors(authIdentityId);
      revokeEverything(authIdentityId, RevocationReason.MFA_CHANGED);
      audit.info("mfa.reset.completed identity={} path=selfService factorRemoved={}", LogSafe.id(authIdentityId), removed);
    });
  }

  @Override
  public void adminReset(String actorId, String targetIdentityId, String stepUpProof) {
    log.debug("mfa.reset.admin.start actor={} target={}", LogSafe.id(actorId), LogSafe.id(targetIdentityId));
    if (!permissions.resolve(actorId).platformPermissions().contains(PlatformPermission.PLATFORM_IAM_MFA_RESET.code())) {
      audit.warn("mfa.reset.rejected actor={} reason=missingPermission", LogSafe.id(actorId));
      throw new ForbiddenException("The platform.iam.mfa.reset permission is required");
    }
    if (targetIdentityId == null || targetIdentityId.isBlank()) {
      throw new com.mnd.iam.common.exception.BadRequestException("identityId: is required");
    }
    if (actorId.equals(targetIdentityId)) {
      log.info("mfa.reset.rejected status=409 reason=ownIdentity actor={}", LogSafe.id(actorId));
      throw new ConflictException("Use the self-service reset for your own authenticator");
    }
    transactions.executeWithoutResult(tx -> {
      if (!status.hasEnabledFactor(targetIdentityId)) {
        log.info("mfa.reset.rejected status=409 reason=noFactor target={}", LogSafe.id(targetIdentityId));
        throw new ConflictException("The identity has no enabled authenticator");
      }
      stepUp.consume(actorId, StepUpAction.PLATFORM_ROLE_CHANGE, MfaResetContract.adminStepUpTarget(targetIdentityId),
          stepUpProof);
      boolean removed = totp.removeFactors(targetIdentityId);
      revokeEverything(targetIdentityId, RevocationReason.ADMIN_ACTION);
      audit.info("mfa.reset.completed identity={} path=admin actor={} factorRemoved={}", LogSafe.id(targetIdentityId),
          LogSafe.id(actorId), removed);
    });
  }

  private void revokeEverything(String authIdentityId, RevocationReason reason) {
    int devicesRevoked = devices.revokeAll(authIdentityId, "mfaReset");
    revocation.revokeAllForIdentity(authIdentityId, reason);
    log.info("mfa.reset.revoked identity={} devices={}", LogSafe.id(authIdentityId), devicesRevoked);
  }

  private Optional<String> verifiedAccountPhone(String authIdentityId) {
    return verifications.findVerifiedAccountPhones(authIdentityId).stream().findFirst();
  }
}
