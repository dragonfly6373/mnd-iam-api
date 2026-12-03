package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.common.api.ApiErrorCode;
import com.mnd.iam.common.exception.ApiException;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogMasking;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.mfa.dto.OtpPurpose;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.dto.StepUpMethod;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import com.mnd.iam.domain.mfa.dto.StepUpProof;
import com.mnd.iam.domain.mfa.dto.VerifiedOtpChallenge;
import com.mnd.iam.domain.mfa.dto.IssuedOtpChallenge;
import com.mnd.iam.domain.mfa.model.AuthStepUpProof;
import com.mnd.iam.domain.mfa.repository.AuthStepUpProofRepository;
import com.mnd.iam.domain.mfa.repository.AuthVerificationRepository;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * {@link StepUpContract} (store-api {@code StepUpService}). A proof is 256 random bits shown once; only its SHA-256 hash
 * is stored, with identity, action, target, and method; it lives five minutes and is consumed once under a row lock.
 *
 * <p>Logging: {@code NOTICE} on {@code audit.mfa.step_up} for an issued and a consumed proof (ids, action, method, and a
 * masked or opaque target); {@code WARNING} for every rejection (reason only); the proof, the code, and the unmasked
 * phone are never logged.
 */
@Service
class StepUpService implements StepUpContract {

  static final Duration PROOF_TTL = Duration.ofMinutes(5);
  static final String BINDING_ACTION = "action";
  static final String BINDING_TARGET = "targetRef";

  private static final Logger log = LoggerFactory.getLogger(StepUpService.class);
  private static final Logger audit = AuditLoggers.get("mfa", "step_up");
  private static final Pattern E164 = Pattern.compile("^\\+[1-9][0-9]{7,14}$");
  private static final SecureRandom RANDOM = new SecureRandom();

  private final OtpChallengeContract otp;
  private final AuthVerificationRepository verifications;
  private final MfaStatusContract status;
  private final TotpContract totp;
  private final AuthStepUpProofRepository proofs;
  private final Clock clock;

  @Autowired
  StepUpService(OtpChallengeContract otp, AuthVerificationRepository verifications, MfaStatusContract status,
      TotpContract totp, AuthStepUpProofRepository proofs) {
    this(otp, verifications, status, totp, proofs, Clock.systemUTC());
  }

  StepUpService(OtpChallengeContract otp, AuthVerificationRepository verifications, MfaStatusContract status,
      TotpContract totp, AuthStepUpProofRepository proofs, Clock clock) {
    this.otp = otp;
    this.verifications = verifications;
    this.status = status;
    this.totp = totp;
    this.proofs = proofs;
    this.clock = clock;
  }

  @Override
  public StepUpOtpRequest requestOtp(String authIdentityId, StepUpAction action, String targetRef) {
    log.debug("mfa.stepUp.request.start action={}", action);
    refuseLinkAction(action);
    String target = canonicalTarget(action, targetRef);
    String phone = verifiedAccountPhone(authIdentityId).orElseThrow(() -> {
      log.info("mfa.stepUp.rejected status=409 reason=noVerifiedPhone identity={}", LogSafe.id(authIdentityId));
      return new ConflictException("No verified account phone. Verify one or use an authenticator app");
    });
    IssuedOtpChallenge issued = otp.issue(authIdentityId, OtpPurpose.STEP_UP, phone,
        Map.of(BINDING_ACTION, action.name(), BINDING_TARGET, target));
    log.info("mfa.stepUp.requested identity={} action={} challenge={}", LogSafe.id(authIdentityId), action, issued.id());
    return new StepUpOtpRequest(issued.id(), mask(phone), issued.expiresAt());
  }

  @Override
  public StepUpProof completeOtp(String authIdentityId, String challengeId, String code) {
    VerifiedOtpChallenge verified = otp.verify(authIdentityId, challengeId, OtpPurpose.STEP_UP, code);
    if (!verifiedAccountPhone(authIdentityId).map(verified.phoneE164()::equals).orElse(false)) {
      // The account phone changed after the code was sent: the code proves a phone that is no longer the account's.
      log.info("mfa.stepUp.rejected status=409 reason=accountPhoneChanged identity={}", LogSafe.id(authIdentityId));
      throw new ConflictException("The account phone has changed");
    }
    String boundAction = verified.binding().get(BINDING_ACTION);
    if (boundAction == null) {
      // A challenge issued for something else (an MFA reset, E04-T06) never becomes a step-up proof.
      audit.warn("stepUp.rejected identity={} reason=wrongChallengeAction", LogSafe.id(authIdentityId));
      throw new ForbiddenException(ApiErrorCode.STEP_UP_REQUIRED, "A valid step-up proof is required for this change");
    }
    StepUpAction action = StepUpAction.valueOf(boundAction);
    refuseLinkAction(action);
    return issueProof(authIdentityId, action, verified.binding().get(BINDING_TARGET), StepUpMethod.PHONE_OTP,
        verified.id());
  }

  @Override
  public StepUpOtpRequest requestOtpToHolderOfLinkedPhone(String actorId, String holderId) {
    log.debug("mfa.stepUp.linkRequest.start");
    String phone = verifiedAccountPhone(holderId).orElseThrow(() -> {
      log.info("mfa.stepUp.rejected status=409 reason=noVerifiedPhone identity={}", LogSafe.id(holderId));
      return new ConflictException("noPhoneHolder");
    });
    IssuedOtpChallenge issued = otp.issue(actorId, OtpPurpose.STEP_UP, phone,
        Map.of(BINDING_ACTION, StepUpAction.IDENTITY_LINK.name(), BINDING_TARGET, holderId));
    log.info("mfa.stepUp.requested identity={} action={} challenge={}", LogSafe.id(actorId), StepUpAction.IDENTITY_LINK,
        issued.id());
    return new StepUpOtpRequest(issued.id(), mask(phone), issued.expiresAt());
  }

  @Override
  public StepUpProof completeOtpOfLinkedPhone(String actorId, String challengeId, String code) {
    VerifiedOtpChallenge verified = otp.verify(actorId, challengeId, OtpPurpose.STEP_UP, code);
    if (!StepUpAction.IDENTITY_LINK.name().equals(verified.binding().get(BINDING_ACTION))) {
      audit.warn("stepUp.rejected identity={} action={} reason=wrongChallengeAction", LogSafe.id(actorId),
          StepUpAction.IDENTITY_LINK);
      throw new ForbiddenException(ApiErrorCode.STEP_UP_REQUIRED, "A valid step-up proof is required for this change");
    }
    String holderId = verified.binding().get(BINDING_TARGET);
    if (!verifiedAccountPhone(holderId).map(verified.phoneE164()::equals).orElse(false)) {
      log.info("mfa.stepUp.rejected status=409 reason=holderPhoneChanged identity={}", LogSafe.id(actorId));
      throw new ConflictException("phoneHolderChanged");
    }
    return issueProof(actorId, StepUpAction.IDENTITY_LINK, holderId, StepUpMethod.PHONE_OTP, verified.id());
  }

  @Override
  public StepUpProof completeTotp(String authIdentityId, StepUpAction action, String targetRef, String code) {
    refuseLinkAction(action);
    String target = canonicalTarget(action, targetRef);
    if (!status.hasEnabledFactor(authIdentityId)) {
      log.info("mfa.stepUp.rejected status=409 reason=noFactor identity={}", LogSafe.id(authIdentityId));
      throw new ConflictException("No authenticator app is enabled");
    }
    if (!totp.verifyStepUpCode(authIdentityId, code)) {
      audit.warn("stepUp.rejected identity={} action={} reason=invalidCode method={}", LogSafe.id(authIdentityId), action,
          StepUpMethod.TOTP);
      throw new BadRequestException("Invalid code");
    }
    return issueProof(authIdentityId, action, target, StepUpMethod.TOTP, null);
  }

  @Override
  @Transactional
  public void consume(String authIdentityId, StepUpAction action, String targetRef, String proof) {
    if (authIdentityId == null || action == null || proof == null || proof.isBlank()) {
      throw rejected(authIdentityId, action, "missing");
    }
    String target;
    try {
      target = canonicalTarget(action, targetRef);
    } catch (ApiException invalid) {
      throw rejected(authIdentityId, action, "invalidTarget");
    }
    AuthStepUpProof locked = proofs.findByProofHashForUpdate(hash(proof.trim()))
        .orElseThrow(() -> rejected(authIdentityId, action, "unknown"));
    OffsetDateTime now = OffsetDateTime.now(clock);
    String reason = rejectionReason(locked, authIdentityId, action, target, now);
    if (reason != null) {
      throw rejected(authIdentityId, action, reason);
    }
    locked.consume(now);
    proofs.saveAndFlush(locked);
    audit.info("stepUp.proof.consumed identity={} proof={} action={}", LogSafe.id(authIdentityId), locked.getId(), action);
  }

  @Override
  @Transactional(readOnly = true)
  public void assertUsable(String authIdentityId, StepUpAction action, String targetRef, String proof) {
    if (authIdentityId == null || action == null || proof == null || proof.isBlank()) {
      throw rejected(authIdentityId, action, "missing");
    }
    String target;
    try {
      target = canonicalTarget(action, targetRef);
    } catch (ApiException invalid) {
      throw rejected(authIdentityId, action, "invalidTarget");
    }
    AuthStepUpProof found = proofs.findByProofHash(hash(proof.trim()))
        .orElseThrow(() -> rejected(authIdentityId, action, "unknown"));
    String reason = rejectionReason(found, authIdentityId, action, target, OffsetDateTime.now(clock));
    if (reason != null) {
      throw rejected(authIdentityId, action, reason);
    }
  }

  private static String rejectionReason(AuthStepUpProof found, String authIdentityId, StepUpAction action, String target,
      OffsetDateTime now) {
    return found.getConsumedAt() != null ? "consumed"
        : !now.isBefore(found.getExpiresAt()) ? "expired"
        : !found.getAuthIdentityId().equals(authIdentityId) || found.getAction() != action
            || !found.getTargetRef().equals(target) ? "mismatch" : null;
  }

  private StepUpProof issueProof(String authIdentityId, StepUpAction action, String target, StepUpMethod method,
      String otpChallengeId) {
    byte[] bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    OffsetDateTime now = OffsetDateTime.now(clock);
    AuthStepUpProof proof = new AuthStepUpProof(UUID.randomUUID().toString(), authIdentityId, action, target, hash(token),
        method, otpChallengeId, now, now.plus(PROOF_TTL));
    proofs.save(proof);
    audit.info("stepUp.proof.issued identity={} proof={} action={} method={} target={}", LogSafe.id(authIdentityId),
        proof.getId(), action, method, logTarget(action, target));
    return new StepUpProof(token, action, target, method, proof.getExpiresAt());
  }

  private Optional<String> verifiedAccountPhone(String authIdentityId) {
    return verifications.findVerifiedAccountPhones(authIdentityId).stream().findFirst();
  }

  /** {@code IDENTITY_LINK} proofs come only from the link's own code to the linked account's phone, never from a generic step-up. */
  private static void refuseLinkAction(StepUpAction action) {
    if (action == StepUpAction.IDENTITY_LINK) {
      log.info("mfa.stepUp.rejected status=400 reason=linkActionHasItsOwnRoute");
      throw new BadRequestException("IDENTITY_LINK has its own route");
    }
  }

  /** The target as the proof binds it: a phone must be E.164, any other target is trimmed text of 1..255 characters. */
  static String canonicalTarget(StepUpAction action, String targetRef) {
    if (action == null) {
      throw new BadRequestException("A step-up action is required");
    }
    if (targetRef == null || targetRef.isBlank() || targetRef.trim().length() > 255) {
      throw new BadRequestException("A step-up target is required");
    }
    String target = targetRef.trim();
    if (action == StepUpAction.ACCOUNT_PHONE_CHANGE && !E164.matcher(target).matches()) {
      throw new BadRequestException("Invalid phone number");
    }
    return target;
  }

  private static String logTarget(StepUpAction action, String target) {
    return switch (action) {
      case ACCOUNT_PHONE_CHANGE -> LogMasking.phone(target);
      case PAYMENT_METHOD_CHANGE -> "omitted";
      case STORE_SETTINGS_CHANGE, PLATFORM_ROLE_CHANGE, PAYMENT_REFUND, IDENTITY_LINK -> LogSafe.id(target);
    };
  }

  /** {@code +84•••••678}: the country prefix and the last three digits. */
  static String mask(String phoneE164) {
    int keep = Math.min(3, phoneE164.length());
    return phoneE164.substring(0, Math.min(3, phoneE164.length())) + "*".repeat(Math.max(0, phoneE164.length() - 3 - keep))
        + phoneE164.substring(phoneE164.length() - keep);
  }

  static String hash(String token) {
    try {
      return Base64.getUrlEncoder().withoutPadding()
          .encodeToString(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is unavailable", e);
    }
  }

  /** A step-up rejection is a rejected security input: {@code WARNING}, reason only (CONTEXT §1). */
  private static ApiException rejected(String authIdentityId, StepUpAction action, String reason) {
    audit.warn("stepUp.rejected identity={} action={} reason={}", LogSafe.id(authIdentityId), action, reason);
    return new ForbiddenException(ApiErrorCode.STEP_UP_REQUIRED, "A valid step-up proof is required for this change");
  }
}
