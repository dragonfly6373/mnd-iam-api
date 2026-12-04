package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.common.exception.ApiException;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.GoneException;
import com.mnd.iam.common.exception.ServiceUnavailableException;
import com.mnd.iam.common.exception.TooManyRequestsException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.mfa.dto.IssuedOtpChallenge;
import com.mnd.iam.domain.mfa.dto.OtpPurpose;
import com.mnd.iam.domain.mfa.dto.VerifiedOtpChallenge;
import com.mnd.iam.domain.mfa.model.AuthOtpChallenge;
import com.mnd.iam.domain.mfa.model.OtpDeliveryOutbox;
import com.mnd.iam.domain.mfa.repository.AuthOtpChallengeRepository;
import com.mnd.iam.domain.mfa.repository.EmailVerificationRepository;
import com.mnd.iam.domain.mfa.repository.OtpDeliveryOutboxRepository;
import jakarta.persistence.EntityManager;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/**
 * {@link OtpChallengeContract}: store-api's engine with a delivery outbox. {@code issue} runs in two transactions: the
 * first (under a per-phone advisory lock) enforces the limits, supersedes older challenges, and writes the challenge and
 * a {@code PENDING} outbox row; the adapter is then called outside any transaction with a five-second limit; the second
 * records {@code SENT} or {@code FAILED} (a failed send soft-deletes the challenge, which still counts toward the limits).
 * A crash between the two leaves a {@code PENDING} row that {@link OtpOutboxSweepJob} abandons. There is no scheduled
 * re-delivery: it would need the code at rest (confirmed by user decision 2026-12-03); a resend is a new challenge.
 *
 * <p>Logging: {@code INFO} for issued and verified challenges (ids only); {@code WARNING} for a rate limit, a wrong or
 * exhausted code (rejected security input, {@code audit.mfa.otp}), and a failed delivery; the code, the HMAC, and the
 * phone number are never logged.
 */
@Service
class OtpChallengeService implements OtpChallengeContract {

  static final Duration CODE_TTL = Duration.ofMinutes(5);
  static final int MAX_ATTEMPTS = 3;
  static final Duration RESEND_COOLDOWN = Duration.ofSeconds(60);
  static final Duration BURST_WINDOW = Duration.ofMinutes(5);
  static final int BURST_LIMIT = 2;
  static final Duration DAILY_WINDOW = Duration.ofHours(24);
  static final int DAILY_LIMIT = 5;
  static final Duration DELIVERY_TIMEOUT = Duration.ofSeconds(5);
  static final int MIN_SECRET_BYTES = 32;

  private static final Logger log = LoggerFactory.getLogger(OtpChallengeService.class);
  private static final Logger audit = AuditLoggers.get("mfa", "otp");
  private static final Pattern E164 = Pattern.compile("^\\+[1-9][0-9]{7,14}$");
  private static final SecureRandom RANDOM = new SecureRandom();

  private final AuthOtpChallengeRepository challenges;
  private final OtpDeliveryOutboxRepository outbox;
  private final ObjectProvider<PhoneOtpDelivery> deliveryProvider;
  private final EmailVerificationRepository emailVerifications;
  private final EntityManager entityManager;
  private final TransactionTemplate transactions;
  private final JsonMapper json;
  private final String hmacSecret;
  private final Clock clock;
  private final ExecutorService deliveryExecutor = Executors.newVirtualThreadPerTaskExecutor();

  @Autowired
  OtpChallengeService(AuthOtpChallengeRepository challenges, OtpDeliveryOutboxRepository outbox,
      ObjectProvider<PhoneOtpDelivery> deliveryProvider, EmailVerificationRepository emailVerifications,
      EntityManager entityManager,
      PlatformTransactionManager transactionManager, JsonMapper json,
      @Value("${iam.verification.code.hmac-secret:}") String hmacSecret) {
    this(challenges, outbox, deliveryProvider, emailVerifications, entityManager, transactionManager, json, hmacSecret, Clock.systemUTC());
  }

  OtpChallengeService(AuthOtpChallengeRepository challenges, OtpDeliveryOutboxRepository outbox,
      ObjectProvider<PhoneOtpDelivery> deliveryProvider, EmailVerificationRepository emailVerifications,
      EntityManager entityManager,
      PlatformTransactionManager transactionManager, JsonMapper json, String hmacSecret, Clock clock) {
    this.challenges = challenges;
    this.outbox = outbox;
    this.deliveryProvider = deliveryProvider;
    this.emailVerifications = emailVerifications;
    this.entityManager = entityManager;
    this.transactions = new TransactionTemplate(transactionManager);
    this.json = json;
    this.hmacSecret = hmacSecret;
    this.clock = clock;
  }

  /** What the first transaction leaves for the delivery step. */
  private record Prepared(String challengeId, String outboxId, String code, OffsetDateTime expiresAt,
      String verifiedEmail) {
    @Override
    public String toString() {
      return "Prepared[challengeId=" + challengeId + ", code=[REDACTED]]";
    }
  }

  @Override
  public IssuedOtpChallenge issue(String authIdentityId, OtpPurpose purpose, String phoneE164,
      Map<String, String> binding) {
    log.debug("mfa.otp.issue.start purpose={}", purpose);
    requireSecret();
    PhoneOtpDelivery delivery = deliveryProvider.getIfAvailable();
    if (delivery == null) {
      log.warn("mfa.otp.issue.unavailable purpose={} reason=deliveryNotConfigured", purpose);
      throw new ServiceUnavailableException("OTP delivery is not configured");
    }
    if (phoneE164 == null || !E164.matcher(phoneE164).matches()) {
      log.info("mfa.otp.issue.rejected status=400 reason=invalidPhone");
      throw new BadRequestException("phone: must be in E.164 format");
    }
    Prepared prepared = transactions.execute(status -> prepare(authIdentityId, purpose, phoneE164, binding, delivery));
    String messageId;
    try {
      messageId = deliverWithin(delivery, authIdentityId, phoneE164, prepared);
    } catch (OtpDeliveryUnavailableException failure) {
      String failureClass = failure.getCause() == null ? "rejected" : failure.getCause().getClass().getSimpleName();
      transactions.executeWithoutResult(status -> recordFailure(prepared, failureClass));
      log.warn("mfa.otp.delivery.failed purpose={} challenge={} channel={} reason={}", purpose, prepared.challengeId(),
          delivery.channel(), failureClass);
      throw new ServiceUnavailableException("OTP delivery is unavailable");
    }
    transactions.executeWithoutResult(status -> recordSent(prepared, messageId));
    log.info("mfa.otp.challenge.issued purpose={} challenge={} channel={}", purpose, prepared.challengeId(),
        delivery.channel());
    return new IssuedOtpChallenge(prepared.challengeId(), phoneE164, prepared.expiresAt());
  }

  private Prepared prepare(String authIdentityId, OtpPurpose purpose, String phoneE164, Map<String, String> binding,
      PhoneOtpDelivery delivery) {
    lockPhone(phoneE164);
    OffsetDateTime now = OffsetDateTime.now(clock);
    enforceLimits(authIdentityId, purpose, phoneE164, now);
    challenges.findAllByAuthIdentityIdAndPurposeAndPhoneE164AndConsumedAtIsNullAndDeletedAtIsNull(authIdentityId, purpose,
        phoneE164).forEach(previous -> previous.setDeletedAt(now));
    String code = "%06d".formatted(RANDOM.nextInt(1_000_000));
    AuthOtpChallenge challenge = new AuthOtpChallenge(UUID.randomUUID().toString(), authIdentityId, purpose, phoneE164,
        writeBinding(binding), hmac(code), delivery.channel(), now, now.plus(CODE_TTL));
    challenges.saveAndFlush(challenge);
    OtpDeliveryOutbox row = new OtpDeliveryOutbox(UUID.randomUUID().toString(), challenge.getId(), delivery.channel(),
        delivery.adapter());
    outbox.saveAndFlush(row);
    // Read in the issuing transaction, only for an adapter that uses it; never logged (E07-T06).
    String verifiedEmail = delivery.usesVerifiedEmail()
        ? emailVerifications.findLatestVerifiedEmail(authIdentityId).orElse(null) : null;
    return new Prepared(challenge.getId(), row.getId(), code, challenge.getExpiresAt(), verifiedEmail);
  }

  /** The adapter call, bounded: a slow provider is a failed delivery, not a hung request. */
  private String deliverWithin(PhoneOtpDelivery delivery, String authIdentityId, String phoneE164, Prepared prepared)
      throws OtpDeliveryUnavailableException {
    Future<String> sending = deliveryExecutor.submit(() -> delivery.send(phoneE164, prepared.code(), prepared.challengeId(), authIdentityId, prepared.verifiedEmail()));
    try {
      return sending.get(DELIVERY_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
    } catch (TimeoutException timeout) {
      sending.cancel(true);
      throw new OtpDeliveryUnavailableException("delivery timed out", timeout);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      throw new OtpDeliveryUnavailableException("delivery interrupted", interrupted);
    } catch (ExecutionException failed) {
      if (failed.getCause() instanceof OtpDeliveryUnavailableException unavailable) {
        throw unavailable;
      }
      throw new OtpDeliveryUnavailableException("delivery failed", failed.getCause());
    }
  }

  private void recordSent(Prepared prepared, String messageId) {
    OffsetDateTime now = OffsetDateTime.now(clock);
    outbox.findById(prepared.outboxId()).ifPresent(row -> {
      row.markSent(now);
      outbox.save(row);
    });
    challenges.findById(prepared.challengeId()).ifPresent(challenge -> {
      challenge.recordDelivery(messageId);
      challenges.save(challenge);
    });
  }

  private void recordFailure(Prepared prepared, String failureClass) {
    OffsetDateTime now = OffsetDateTime.now(clock);
    outbox.findById(prepared.outboxId()).ifPresent(row -> {
      row.markFailed(failureClass);
      outbox.save(row);
    });
    // The row stays and counts toward the limits (ADR-029 §3), but the code can no longer be verified.
    challenges.findById(prepared.challengeId()).ifPresent(challenge -> {
      challenge.setDeletedAt(now);
      challenges.save(challenge);
    });
  }

  @Override
  public VerifiedOtpChallenge verify(String authIdentityId, String challengeId, OtpPurpose purpose, String code) {
    log.debug("mfa.otp.verify.start purpose={}", purpose);
    requireSecret();
    // A wrong code's attempt count must be committed while the call still fails, so the failure is returned, not thrown.
    Outcome outcome = transactions.execute(status -> verifyLocked(authIdentityId, challengeId, purpose, code));
    if (outcome.failure() != null) {
      throw outcome.failure();
    }
    return outcome.verified();
  }

  private record Outcome(VerifiedOtpChallenge verified, ApiException failure) {}

  private Outcome verifyLocked(String authIdentityId, String challengeId, OtpPurpose purpose, String code) {
    String phone = challenges.findPhone(challengeId, authIdentityId, purpose)
        .orElseThrow(() -> rejected(purpose, challengeId, "unknownChallenge"));
    // Same lock order as issue: the phone first, then the challenge row.
    lockPhone(phone);
    AuthOtpChallenge challenge = challenges.findForUpdate(challengeId, authIdentityId, purpose)
        .orElseThrow(() -> rejected(purpose, challengeId, "unknownChallenge"));
    OffsetDateTime now = OffsetDateTime.now(clock);
    if (challenge.getConsumedAt() != null) {
      log.info("mfa.otp.verify.rejected purpose={} challenge={} reason=alreadyUsed", purpose, challengeId);
      throw new ConflictException("This code has already been used");
    }
    if (!now.isBefore(challenge.getExpiresAt())) {
      log.info("mfa.otp.verify.rejected purpose={} challenge={} reason=expired", purpose, challengeId);
      throw new GoneException("This code has expired");
    }
    if (challenge.getAttemptCount() >= MAX_ATTEMPTS) {
      audit.warn("auth.otp.exhausted identity={} purpose={} challenge={} attempts={}", LogSafe.id(authIdentityId), purpose,
          LogSafe.id(challengeId), challenge.getAttemptCount());
      throw invalidCode();
    }
    if (code == null || !MessageDigest.isEqual(challenge.getCodeHash().getBytes(StandardCharsets.US_ASCII),
        hmac(code).getBytes(StandardCharsets.US_ASCII))) {
      challenge.recordFailedAttempt();
      challenges.saveAndFlush(challenge);
      audit.warn("auth.otp.failed identity={} purpose={} challenge={} attempts={}", LogSafe.id(authIdentityId), purpose,
          LogSafe.id(challengeId), challenge.getAttemptCount());
      if (challenge.getAttemptCount() >= MAX_ATTEMPTS) {
        audit.warn("auth.otp.exhausted identity={} purpose={} challenge={} attempts={}", LogSafe.id(authIdentityId), purpose,
            LogSafe.id(challengeId), challenge.getAttemptCount());
      }
      return new Outcome(null, invalidCode());
    }
    challenge.consume(now);
    challenges.saveAndFlush(challenge);
    log.info("mfa.otp.challenge.verified purpose={} challenge={}", purpose, challengeId);
    return new Outcome(new VerifiedOtpChallenge(challenge.getId(), purpose, challenge.getPhoneE164(), readBinding(challenge)), null);
  }

  private void enforceLimits(String authIdentityId, OtpPurpose purpose, String phoneE164, OffsetDateTime now) {
    if (challenges.existsByAuthIdentityIdAndPurposeAndPhoneE164AndCreatedAtAfter(authIdentityId, purpose, phoneE164,
        now.minus(RESEND_COOLDOWN))) {
      log.warn("mfa.otp.issue.rateLimited purpose={} reason=cooldown", purpose);
      throw new TooManyRequestsException("A code was sent recently. Wait before requesting another");
    }
    OffsetDateTime burstStart = now.minus(BURST_WINDOW);
    if (challenges.countByPhoneE164AndCreatedAtAfter(phoneE164, burstStart) >= BURST_LIMIT
        || challenges.countByAuthIdentityIdAndCreatedAtAfter(authIdentityId, burstStart) >= BURST_LIMIT) {
      log.warn("mfa.otp.issue.rateLimited purpose={} reason=burst", purpose);
      throw new TooManyRequestsException("Too many codes requested. Try again in a few minutes");
    }
    OffsetDateTime dayStart = now.minus(DAILY_WINDOW);
    if (challenges.countByPhoneE164AndCreatedAtAfter(phoneE164, dayStart) >= DAILY_LIMIT
        || challenges.countByAuthIdentityIdAndCreatedAtAfter(authIdentityId, dayStart) >= DAILY_LIMIT) {
      log.warn("mfa.otp.issue.rateLimited purpose={} reason=daily", purpose);
      throw new TooManyRequestsException("The daily code limit has been reached");
    }
  }

  private void lockPhone(String phoneE164) {
    entityManager.createNativeQuery("select pg_advisory_xact_lock(hashtextextended(:key, 0))")
        .setParameter("key", "iam.otp.phone:" + phoneE164).getSingleResult();
  }

  private void requireSecret() {
    if (hmacSecret == null || hmacSecret.getBytes(StandardCharsets.UTF_8).length < MIN_SECRET_BYTES) {
      log.warn("mfa.otp.unavailable reason=secretNotConfigured");
      throw new ServiceUnavailableException("OTP is not configured");
    }
  }

  private String hmac(String code) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(hmacSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(code.getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.GeneralSecurityException e) {
      throw new IllegalStateException("HMAC-SHA256 is unavailable", e);
    }
  }

  private String writeBinding(Map<String, String> binding) {
    try {
      return json.writeValueAsString(binding == null ? Map.of() : binding);
    } catch (JacksonException e) {
      throw new IllegalStateException("Could not serialize the OTP binding", e);
    }
  }

  private Map<String, String> readBinding(AuthOtpChallenge challenge) {
    try {
      return json.readValue(challenge.getBinding(), new tools.jackson.core.type.TypeReference<Map<String, String>>() {});
    } catch (JacksonException e) {
      throw new IllegalStateException("OTP challenge binding is invalid", e);
    }
  }

  private ApiException rejected(OtpPurpose purpose, String challengeId, String reason) {
    log.info("mfa.otp.verify.rejected purpose={} challenge={} reason={}", purpose, LogSafe.id(challengeId), reason);
    return invalidCode();
  }

  private static ApiException invalidCode() {
    return new BadRequestException("Invalid code");
  }

}
