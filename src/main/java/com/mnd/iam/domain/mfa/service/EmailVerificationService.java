package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.common.exception.ApiException;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.GoneException;
import com.mnd.iam.common.exception.ServiceUnavailableException;
import com.mnd.iam.common.exception.TooManyRequestsException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogMasking;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.mfa.dto.EmailVerificationRequest;
import com.mnd.iam.domain.mfa.dto.VerifiedEmail;
import com.mnd.iam.domain.mfa.repository.EmailVerificationRepository;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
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
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@link EmailVerificationContract} on {@code auth_verification} (store-api SAD §9 values). The code's HMAC-SHA-256 uses
 * {@code IAM_VERIFICATION_CODE_HMAC_SECRET} (the OTP engine's secret, at least 32 bytes; confirmed by user decision
 * 2026-12-04: one secret serves both). {@code NOTICE} on {@code audit.mfa.email} for a verified address (masked),
 * {@code WARNING} for a wrong code or an exhausted request; the code, the digest, and the address are never logged
 * unmasked.
 */
@Service
class EmailVerificationService implements EmailVerificationContract {

  static final int MAX_FAILED_ATTEMPTS = 5;
  static final int DAILY_LIMIT = 10;
  static final int MIN_SECRET_BYTES = 32;

  private static final Logger log = LoggerFactory.getLogger(EmailVerificationService.class);
  private static final Logger audit = AuditLoggers.get("mfa", "email");
  private static final Pattern EMAIL = Pattern.compile("^[^\\s@]{1,64}@[^\\s@.]+(\\.[^\\s@.]+)+$");
  private static final SecureRandom RANDOM = new SecureRandom();

  private final EmailVerificationRepository verifications;
  private final List<EmailDelivery> deliveries;
  private final TransactionTemplate transactions;
  private final JsonMapper json;
  private final String hmacSecret;
  private final Duration codeTtl;
  private final Duration resendInterval;
  private final Clock clock;

  @Autowired
  EmailVerificationService(EmailVerificationRepository verifications, ObjectProvider<EmailDelivery> deliveries,
      PlatformTransactionManager transactionManager, JsonMapper json,
      @Value("${iam.verification.code.hmac-secret:}") String hmacSecret,
      @Value("${iam.verification.email.code-ttl:PT10M}") Duration codeTtl,
      @Value("${iam.verification.email.resend-interval:PT1M}") Duration resendInterval) {
    this(verifications, deliveries.orderedStream().sorted(
            java.util.Comparator.comparing(delivery -> "notification_api".equals(delivery.adapter()) ? 0 : "smtp".equals(delivery.adapter()) ? 1 : 2)).toList(),
        transactionManager, json, hmacSecret, codeTtl, resendInterval, Clock.systemUTC());
  }

  EmailVerificationService(EmailVerificationRepository verifications, List<EmailDelivery> deliveries,
      PlatformTransactionManager transactionManager, JsonMapper json, String hmacSecret, Duration codeTtl,
      Duration resendInterval, Clock clock) {
    this.verifications = verifications;
    this.deliveries = List.copyOf(deliveries);
    this.transactions = new TransactionTemplate(transactionManager);
    this.json = json;
    this.hmacSecret = hmacSecret;
    this.codeTtl = codeTtl;
    this.resendInterval = resendInterval;
    this.clock = clock;
  }

  @Override
  public EmailVerificationRequest request(String authIdentityId, String emailInput) {
    log.debug("mfa.email.request.start identity={}", LogSafe.id(authIdentityId));
    String email = normalize(emailInput);
    requireSecret();
    EmailDelivery delivery = deliveries.stream().findFirst().orElseThrow(() -> {
      log.warn("mfa.email.unavailable reason=noDeliveryAdapter");
      return new ServiceUnavailableException("Email verification is not configured");
    });
    String code = String.format("%06d", RANDOM.nextInt(1_000_000));
    String id = UUID.randomUUID().toString();
    OffsetDateTime now = OffsetDateTime.now(clock);
    OffsetDateTime expiresAt = now.plus(codeTtl);
    transactions.executeWithoutResult(tx -> {
      verifications.lock(authIdentityId, email);
      if (!verifications.identityIsActive(authIdentityId)) {
        throw new ConflictException("The identity is not active");
      }
      if (verifications.isVerified(authIdentityId, email)) {
        log.info("mfa.email.rejected status=409 reason=alreadyVerified identity={}", LogSafe.id(authIdentityId));
        throw new ConflictException("This email address is already verified");
      }
      if (verifications.latestRequestedAt(authIdentityId, email).filter(last -> last.plus(resendInterval).isAfter(now))
          .isPresent()) {
        log.warn("mfa.email.rateLimited reason=resendInterval identity={}", LogSafe.id(authIdentityId));
        throw new TooManyRequestsException("A code was sent recently. Wait before requesting another");
      }
      if (verifications.countRequestedSince(authIdentityId, now.minusHours(24)) >= DAILY_LIMIT) {
        log.warn("mfa.email.rateLimited reason=daily identity={}", LogSafe.id(authIdentityId));
        throw new TooManyRequestsException("The daily code limit has been reached");
      }
      verifications.softDeletePending(authIdentityId, email);
      ObjectNode metadata = json.createObjectNode();
      metadata.put("codeHmac", hmac(code));
      metadata.put("expiresAt", expiresAt.toString());
      metadata.put("failedAttempts", 0);
      verifications.insertPending(id, authIdentityId, email, delivery.adapter(), metadata.toString());
    });
    try {
      delivery.send(email, code, id, authIdentityId);
    } catch (OtpDeliveryUnavailableException failed) {
      // The request stays on the ledger (soft-deleted) so it still counts toward the limits.
      verifications.softDelete(id);
      log.warn("mfa.email.delivery.unavailable identity={} verification={} adapter={}", LogSafe.id(authIdentityId), id,
          delivery.adapter());
      throw new ServiceUnavailableException("The code could not be sent");
    }
    log.info("mfa.email.requested identity={} verification={} adapter={}", LogSafe.id(authIdentityId), id,
        delivery.adapter());
    return new EmailVerificationRequest(id, LogMasking.email(email), expiresAt);
  }

  @Override
  @Transactional(noRollbackFor = ApiException.class)
  public VerifiedEmail complete(String authIdentityId, String verificationId, String code) {
    log.debug("mfa.email.complete.start identity={}", LogSafe.id(authIdentityId));
    requireSecret();
    if (verificationId == null || verificationId.isBlank() || code == null || code.isBlank()) {
      throw new BadRequestException("verificationId and code are required");
    }
    EmailVerificationRepository.Row row = verifications.lockById(verificationId, authIdentityId).orElseThrow(() -> {
      log.info("mfa.email.rejected status=400 reason=unknownVerification identity={}", LogSafe.id(authIdentityId));
      return new BadRequestException("The code is not valid");
    });
    if (row.verifiedAt() != null) {
      throw new ConflictException("This email address is already verified");
    }
    ObjectNode metadata = (ObjectNode) readTree(row.metadata());
    OffsetDateTime now = OffsetDateTime.now(clock);
    if (!OffsetDateTime.parse(metadata.path("expiresAt").asText()).isAfter(now)) {
      log.info("mfa.email.rejected status=410 reason=expired identity={}", LogSafe.id(authIdentityId));
      throw new GoneException("The code has expired");
    }
    int failures = metadata.path("failedAttempts").asInt(0);
    if (failures >= MAX_FAILED_ATTEMPTS) {
      audit.warn("email.rejected identity={} reason=attemptsExhausted", LogSafe.id(authIdentityId));
      throw new BadRequestException("The code is not valid");
    }
    boolean matches = MessageDigest.isEqual(hmac(code.trim()).getBytes(StandardCharsets.US_ASCII),
        metadata.path("codeHmac").asText().getBytes(StandardCharsets.US_ASCII));
    if (!matches) {
      metadata.put("failedAttempts", failures + 1);
      verifications.updateMetadata(row.id(), metadata.toString());
      audit.warn("email.rejected identity={} reason=wrongCode failures={}", LogSafe.id(authIdentityId), failures + 1);
      throw new BadRequestException("The code is not valid");
    }
    metadata.remove("codeHmac");
    metadata.remove("failedAttempts");
    verifications.markVerified(row.id(), metadata.toString());
    audit.info("email.verified identity={} email={} verification={}", LogSafe.id(authIdentityId),
        LogMasking.email(row.email()), row.id());
    return new VerifiedEmail(row.id(), row.email(), now);
  }

  private String normalize(String input) {
    String email = input == null ? "" : input.trim().toLowerCase(Locale.ROOT);
    if (email.isEmpty() || email.length() > 254 || !EMAIL.matcher(email).matches()) {
      log.info("mfa.email.rejected status=400 reason=invalidAddress");
      throw new BadRequestException("email: is not a valid address");
    }
    return email;
  }

  private JsonNode readTree(String text) {
    return json.readTree(text);
  }

  private void requireSecret() {
    if (hmacSecret == null || hmacSecret.getBytes(StandardCharsets.UTF_8).length < MIN_SECRET_BYTES) {
      log.warn("mfa.email.unavailable reason=secretNotConfigured");
      throw new ServiceUnavailableException("Email verification is not configured");
    }
  }

  private String hmac(String code) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(hmacSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(code.getBytes(StandardCharsets.UTF_8)));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("HMAC-SHA-256 is unavailable", e);
    }
  }
}
