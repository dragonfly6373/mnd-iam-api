package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogMasking;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.mfa.dto.IssuedOtpChallenge;
import com.mnd.iam.domain.mfa.dto.OtpPurpose;
import com.mnd.iam.domain.mfa.dto.PhoneKind;
import com.mnd.iam.domain.mfa.dto.ProviderPhoneOutcome;
import com.mnd.iam.domain.mfa.dto.PhoneVerificationRequest;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.dto.VerifiedOtpChallenge;
import com.mnd.iam.domain.mfa.dto.VerifiedPhone;
import com.mnd.iam.domain.mfa.repository.PhoneVerificationRepository;
import com.mnd.iam.domain.mfa.repository.TotpFactorRepository;
import com.mnd.iam.domain.sso.dto.RevocationReason;
import com.mnd.iam.domain.sso.service.TokenRevocationContract;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * {@link PhoneVerificationContract} on the OTP engine ({@code PHONE_VERIFICATION}). The challenge binding records the
 * kind and, for an account phone, the account phone at request time ({@code previous}), so a code requested before
 * another phone was verified cannot replace it. Completion runs in one transaction: it locks the identity row, then the
 * phone, so concurrent replacements leave exactly one account phone and two identities cannot both claim a number.
 * Ownership by another identity is reported only here, so a request does not reveal who owns a number.
 *
 * <p>Logging: {@code INFO} for a request; {@code NOTICE} on {@code audit.mfa.phone} for a verified phone (masked
 * number, ids); {@code WARNING} for a refused completion (reason only). The code, the proof, and the unmasked phone are
 * never logged.
 */
@Service
class PhoneVerificationService implements PhoneVerificationContract {

  static final String BINDING_KIND = "kind";
  static final String BINDING_PREVIOUS = "previous";

  private static final Logger log = LoggerFactory.getLogger(PhoneVerificationService.class);
  private static final Logger audit = AuditLoggers.get("mfa", "phone");

  private final OtpChallengeContract otp;
  private final StepUpContract stepUp;
  private final PhoneVerificationRepository phones;
  private final TotpFactorRepository identityLock;
  private final TrustedDeviceContract devices;
  private final TokenRevocationContract revocation;
  private final TransactionTemplate transactions;

  PhoneVerificationService(OtpChallengeContract otp, StepUpContract stepUp, PhoneVerificationRepository phones,
      TotpFactorRepository identityLock, TrustedDeviceContract devices, TokenRevocationContract revocation,
      PlatformTransactionManager transactionManager) {
    this.transactions = new TransactionTemplate(transactionManager);
    this.otp = otp;
    this.stepUp = stepUp;
    this.phones = phones;
    this.identityLock = identityLock;
    this.devices = devices;
    this.revocation = revocation;
  }

  @Override
  public PhoneVerificationRequest request(String authIdentityId, String phoneInput, PhoneKind kind, String stepUpProof) {
    log.debug("mfa.phone.request.start kind={}", kind);
    if (kind == null) {
      throw new BadRequestException("A phone kind is required");
    }
    String phone = PhoneNumbers.normalize(phoneInput);
    String previous = "";
    boolean replacement = false;
    if (kind == PhoneKind.ACCOUNT) {
      List<String> current = phones.accountPhones(authIdentityId);
      previous = current.isEmpty() ? "" : current.get(0);
      if (previous.equals(phone)) {
        log.info("mfa.phone.rejected status=409 reason=alreadyAccountPhone identity={}", LogSafe.id(authIdentityId));
        throw new ConflictException("This is already the account phone");
      }
      replacement = !previous.isEmpty();
      if (replacement) {
        stepUp.assertUsable(authIdentityId, StepUpAction.ACCOUNT_PHONE_CHANGE, phone, stepUpProof);
      }
    }
    IssuedOtpChallenge issued = otp.issue(authIdentityId, OtpPurpose.PHONE_VERIFICATION, phone,
        Map.of(BINDING_KIND, kind.name(), BINDING_PREVIOUS, previous));
    if (replacement) {
      // Consumed only after the code is out. A concurrent use of the same proof can still win this race; the code that
      // went out is for the very phone the proof authorized, so nothing unauthorized is reachable.
      stepUp.consume(authIdentityId, StepUpAction.ACCOUNT_PHONE_CHANGE, phone, stepUpProof);
    }
    log.info("mfa.phone.requested identity={} kind={} challenge={}", LogSafe.id(authIdentityId), kind, issued.id());
    return new PhoneVerificationRequest(issued.id(), phone, kind, issued.expiresAt());
  }

  @Override
  public VerifiedPhone complete(String authIdentityId, String challengeId, String code) {
    // The code check commits on its own (a wrong code's attempt count must survive the failure); the write is one transaction.
    VerifiedOtpChallenge verified = otp.verify(authIdentityId, challengeId, OtpPurpose.PHONE_VERIFICATION, code);
    return transactions.execute(status -> apply(authIdentityId, verified));
  }

  private VerifiedPhone apply(String authIdentityId, VerifiedOtpChallenge verified) {
    PhoneKind kind = PhoneKind.valueOf(verified.binding().get(BINDING_KIND));
    String phone = verified.phoneE164();
    String previous = verified.binding().getOrDefault(BINDING_PREVIOUS, "");
    if (!identityLock.lockIdentity(authIdentityId)) {
      throw new ConflictException("The identity is not active");
    }
    phones.lockPhone(phone);
    VerifiedPhone result = kind == PhoneKind.ACCOUNT ? completeAccount(authIdentityId, phone, previous)
        : completeContact(authIdentityId, phone);
    audit.info("phone.verified identity={} kind={} phone={} verification={}", LogSafe.id(authIdentityId), kind,
        LogMasking.phone(phone), result.verificationId());
    return result;
  }

  private VerifiedPhone completeAccount(String authIdentityId, String phone, String previous) {
    List<String> current = phones.accountPhones(authIdentityId);
    String now = current.isEmpty() ? "" : current.get(0);
    if (now.equals(phone)) {
      return phones.findVerified(authIdentityId, phone, PhoneKind.ACCOUNT.entityType()).map(row -> toDto(row, PhoneKind.ACCOUNT))
          .orElseThrow(() -> new ConflictException("The account phone has changed"));
    }
    if (!now.equals(previous)) {
      audit.warn("phone.rejected identity={} reason=accountPhoneChanged", LogSafe.id(authIdentityId));
      throw new ConflictException("The account phone has changed since the code was sent");
    }
    if (phones.accountPhoneOwnedByOther(phone, authIdentityId)) {
      audit.warn("phone.rejected identity={} reason=ownedByAnotherIdentity", LogSafe.id(authIdentityId));
      throw new ConflictException("This phone number cannot be used");
    }
    phones.softDeleteAccountPhones(authIdentityId);
    String id = UUID.randomUUID().toString();
    phones.insertVerified(id, authIdentityId, phone, PhoneKind.ACCOUNT.entityType());
    devices.revokeAll(authIdentityId, "accountPhone");
    if (!now.isEmpty()) {
      revocation.revokeAllForIdentity(authIdentityId, RevocationReason.ACCOUNT_PHONE_CHANGED);
    }
    return phones.findVerified(authIdentityId, phone, PhoneKind.ACCOUNT.entityType()).map(row -> toDto(row, PhoneKind.ACCOUNT))
        .orElseThrow(() -> new IllegalStateException("The verified phone row is missing"));
  }

  private VerifiedPhone completeContact(String authIdentityId, String phone) {
    String type = PhoneKind.CONTACT.entityType();
    if (phones.refreshVerified(authIdentityId, phone, type) == 0) {
      phones.insertVerified(UUID.randomUUID().toString(), authIdentityId, phone, type);
    }
    return phones.findVerified(authIdentityId, phone, type).map(row -> toDto(row, PhoneKind.CONTACT))
        .orElseThrow(() -> new IllegalStateException("The verified phone row is missing"));
  }

  @Override
  public ProviderPhoneOutcome recordProviderVerifiedAccountPhone(String authIdentityId, String phoneInput, String source) {
    String phone = PhoneNumbers.normalize(phoneInput);
    ProviderPhoneOutcome outcome = transactions.execute(status -> {
      if (!identityLock.lockIdentity(authIdentityId)) {
        throw new ConflictException("The identity is not active");
      }
      phones.lockPhone(phone);
      List<String> current = phones.accountPhones(authIdentityId);
      if (!current.isEmpty()) {
        return current.get(0).equals(phone) ? ProviderPhoneOutcome.ALREADY_ACCOUNT_PHONE
            : ProviderPhoneOutcome.DIFFERENT_PHONE_KEPT;
      }
      if (phones.accountPhoneOwnedByOther(phone, authIdentityId)) {
        return ProviderPhoneOutcome.HELD_BY_OTHER;
      }
      String id = UUID.randomUUID().toString();
      phones.insertVerified(id, authIdentityId, phone, PhoneKind.ACCOUNT.entityType(), source);
      devices.revokeAll(authIdentityId, "accountPhone");
      audit.info("phone.verified identity={} kind={} phone={} verification={} source={}", LogSafe.id(authIdentityId),
          PhoneKind.ACCOUNT, LogMasking.phone(phone), id, source);
      return ProviderPhoneOutcome.RECORDED;
    });
    log.info("mfa.phone.providerVerified identity={} outcome={}", LogSafe.id(authIdentityId), outcome);
    return outcome;
  }

  @Override
  @Transactional
  public int releaseAccountPhones(String authIdentityId) {
    int released = phones.accountPhones(authIdentityId).size();
    phones.softDeleteAccountPhones(authIdentityId);
    log.info("mfa.phone.released identity={} count={}", LogSafe.id(authIdentityId), released);
    return released;
  }

  @Override
  public String normalizeMobile(String phoneInput) {
    return PhoneNumbers.normalize(phoneInput);
  }

  @Override
  @Transactional(readOnly = true)
  public Optional<String> findAccountPhoneHolder(String phoneInput, String exceptIdentityId) {
    String phone;
    try {
      phone = PhoneNumbers.normalize(phoneInput);
    } catch (BadRequestException invalid) {
      return Optional.empty();
    }
    return phones.accountPhoneHolder(phone, exceptIdentityId == null ? "" : exceptIdentityId);
  }

  @Override
  @Transactional(readOnly = true)
  public Optional<VerifiedPhone> findVerified(String authIdentityId, String phoneInput, PhoneKind kind) {
    if (authIdentityId == null || authIdentityId.isBlank() || kind == null) {
      return Optional.empty();
    }
    String phone;
    try {
      phone = PhoneNumbers.normalize(phoneInput);
    } catch (BadRequestException invalid) {
      return Optional.empty();
    }
    return phones.findVerified(authIdentityId, phone, kind.entityType()).map(row -> toDto(row, kind));
  }

  private static VerifiedPhone toDto(PhoneVerificationRepository.Row row, PhoneKind kind) {
    return new VerifiedPhone(row.id(), row.phone(), kind, row.verifiedAt());
  }
}
