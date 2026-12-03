package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.mfa.dto.DeviceCheck;
import com.mnd.iam.domain.mfa.dto.IssuedDevice;
import com.mnd.iam.domain.mfa.dto.IssuedOtpChallenge;
import com.mnd.iam.domain.mfa.dto.OtpPurpose;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import com.mnd.iam.domain.mfa.dto.TrustedDeviceView;
import com.mnd.iam.domain.mfa.dto.VerifiedOtpChallenge;
import com.mnd.iam.domain.mfa.repository.PhoneVerificationRepository;
import com.mnd.iam.domain.mfa.repository.TotpFactorRepository;
import com.mnd.iam.domain.mfa.repository.TrustedDeviceRepository;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * {@link TrustedDeviceContract}. Registration runs under the identity row lock, so the 20-device cap holds under
 * concurrency. A device that passed a phone code ({@code PHONE_OTP}) is the only trust once a verified account phone
 * exists; a device registered earlier without one ({@code UNVERIFIED_LOGIN}) must pass a code (ADR-029 D1).
 *
 * <p>Logging: {@code NOTICE} on {@code audit.mfa.trusted_device} when a device is registered, trusted by code, or
 * revoked; a refused challenge completion is {@code WARNING}; tokens, hashes, and phone numbers are never logged.
 */
@Service
class TrustedDeviceService implements TrustedDeviceContract {

  static final Duration TRUST = Duration.ofDays(30);
  static final Duration SLIDE_AFTER = Duration.ofMinutes(5);
  static final int MAX_ACTIVE = 20;
  static final String PHONE_OTP = "PHONE_OTP";
  static final String UNVERIFIED_LOGIN = "UNVERIFIED_LOGIN";
  private static final int MAX_TOKEN_LENGTH = 128;
  private static final int MAX_USER_AGENT = 512;

  private static final Logger log = LoggerFactory.getLogger(TrustedDeviceService.class);
  private static final Logger audit = AuditLoggers.get("mfa", "trusted_device");
  private static final SecureRandom RANDOM = new SecureRandom();

  private final TrustedDeviceRepository devices;
  private final PhoneVerificationRepository phones;
  private final TotpFactorRepository identityLock;
  private final OtpChallengeContract otp;
  private final TransactionTemplate transactions;
  private final Clock clock;

  @Autowired
  TrustedDeviceService(TrustedDeviceRepository devices, PhoneVerificationRepository phones, TotpFactorRepository identityLock,
      OtpChallengeContract otp, PlatformTransactionManager transactionManager) {
    this(devices, phones, identityLock, otp, transactionManager, Clock.systemUTC());
  }

  TrustedDeviceService(TrustedDeviceRepository devices, PhoneVerificationRepository phones, TotpFactorRepository identityLock,
      OtpChallengeContract otp, PlatformTransactionManager transactionManager, Clock clock) {
    this.devices = devices;
    this.phones = phones;
    this.identityLock = identityLock;
    this.otp = otp;
    this.transactions = new TransactionTemplate(transactionManager);
    this.clock = clock;
  }

  @Override
  public DeviceCheck check(String authIdentityId, String deviceToken, String userAgent) {
    boolean hasPhone = !phones.accountPhones(authIdentityId).isEmpty();
    OffsetDateTime now = OffsetDateTime.now(clock);
    if (deviceToken != null && !deviceToken.isBlank() && deviceToken.length() <= MAX_TOKEN_LENGTH) {
      Optional<TrustedDeviceRepository.Row> known = devices.findByHash(StepUpService.hash(deviceToken.trim()));
      if (known.isPresent() && known.get().identityId().equals(authIdentityId) && known.get().revokedAt() == null
          && now.isBefore(known.get().trustedUntil())
          && (!hasPhone || PHONE_OTP.equals(known.get().verifiedBy()))) {
        TrustedDeviceRepository.Row row = known.get();
        if (row.lastSeenAt().isBefore(now.minus(SLIDE_AFTER))) {
          devices.touch(row.id(), now, now.plus(TRUST));
        }
        log.debug("mfa.device.trusted identity={}", LogSafe.id(authIdentityId));
        return new DeviceCheck(DeviceCheck.Outcome.TRUSTED);
      }
    }
    if (hasPhone) {
      log.info("mfa.device.challengeRequired identity={}", LogSafe.id(authIdentityId));
      return new DeviceCheck(DeviceCheck.Outcome.CHALLENGE_REQUIRED);
    }
    // Without a verified phone no code can ever be asked, so a trusted device would change nothing, and a device is
    // trusted only on the user's explicit choice (user decision 2026-12-03). Nothing is registered.
    log.debug("mfa.device.noCheckPossible identity={}", LogSafe.id(authIdentityId));
    return new DeviceCheck(DeviceCheck.Outcome.NO_CHECK_POSSIBLE);
  }

  @Override
  public StepUpOtpRequest requestChallenge(String authIdentityId) {
    String phone = phones.accountPhones(authIdentityId).stream().findFirst().orElseThrow(() -> {
      log.info("mfa.device.challenge.rejected status=409 reason=noVerifiedPhone identity={}", LogSafe.id(authIdentityId));
      return new ConflictException("No verified account phone");
    });
    IssuedOtpChallenge issued = otp.issue(authIdentityId, OtpPurpose.NEW_DEVICE_LOGIN, phone, Map.of());
    log.info("mfa.device.challenge.sent identity={} challenge={}", LogSafe.id(authIdentityId), issued.id());
    return new StepUpOtpRequest(issued.id(), StepUpService.mask(phone), issued.expiresAt());
  }

  @Override
  public Optional<IssuedDevice> completeChallenge(String authIdentityId, String challengeId, String code, String userAgent,
      boolean trustDevice) {
    VerifiedOtpChallenge verified = otp.verify(authIdentityId, challengeId, OtpPurpose.NEW_DEVICE_LOGIN, code);
    if (!phones.accountPhones(authIdentityId).contains(verified.phoneE164())) {
      audit.warn("device.rejected identity={} reason=accountPhoneChanged", LogSafe.id(authIdentityId));
      throw new ConflictException("The account phone has changed");
    }
    if (!trustDevice) {
      audit.info("device.challenge.passedNotTrusted identity={}", LogSafe.id(authIdentityId));
      return Optional.empty();
    }
    return Optional.of(register(authIdentityId, PHONE_OTP, userAgent));
  }

  private IssuedDevice register(String authIdentityId, String verifiedBy, String userAgent) {
    byte[] bytes = new byte[32];
    RANDOM.nextBytes(bytes);
    String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    OffsetDateTime now = OffsetDateTime.now(clock);
    OffsetDateTime until = now.plus(TRUST);
    String id = UUID.randomUUID().toString();
    String agent = userAgent == null ? null : userAgent.length() > MAX_USER_AGENT ? userAgent.substring(0, MAX_USER_AGENT) : userAgent;
    int dropped = transactions.execute(status -> {
      if (!identityLock.lockIdentity(authIdentityId)) {
        throw new ConflictException("The identity is not active");
      }
      devices.insert(id, authIdentityId, StepUpService.hash(token), null, agent, verifiedBy, now, until);
      return devices.revokeBeyond(authIdentityId, MAX_ACTIVE);
    });
    audit.info("device.registered identity={} device={} via={} evicted={}", LogSafe.id(authIdentityId), id, verifiedBy, dropped);
    return new IssuedDevice(id, token, until);
  }

  @Override
  @Transactional(readOnly = true)
  public List<TrustedDeviceView> list(String authIdentityId) {
    return devices.listActive(authIdentityId, OffsetDateTime.now(clock)).stream()
        .map(row -> new TrustedDeviceView(row.id(), row.label(), row.userAgent(), row.verifiedBy(), row.lastSeenAt(),
            row.trustedUntil(), row.createdAt()))
        .toList();
  }

  @Override
  @Transactional
  public void revoke(String authIdentityId, String deviceId) {
    if (devices.revoke(authIdentityId, deviceId) == 0) {
      log.info("mfa.device.revoke.rejected status=404 identity={}", LogSafe.id(authIdentityId));
      throw new ResourceNotFoundException("Device not found");
    }
    audit.info("device.revoked identity={} device={}", LogSafe.id(authIdentityId), LogSafe.id(deviceId));
  }

  @Override
  @Transactional
  public int revokeAll(String authIdentityId, String reason) {
    int revoked = devices.revokeAll(authIdentityId);
    if (revoked > 0) {
      audit.info("trustedDevice.revokedAll identity={} reason={} count={}", LogSafe.id(authIdentityId), reason, revoked);
    }
    return revoked;
  }
}
