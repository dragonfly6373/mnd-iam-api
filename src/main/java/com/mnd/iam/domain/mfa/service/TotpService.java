package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.common.exception.ApiException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.GoneException;
import com.mnd.iam.common.exception.ServiceUnavailableException;
import com.mnd.iam.common.exception.UnauthorizedException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.mfa.dto.RecoveryCodes;
import com.mnd.iam.domain.mfa.dto.TotpEnrollment;
import com.mnd.iam.domain.mfa.repository.TotpFactorRepository;
import com.mnd.iam.domain.mfa.repository.TotpFactorRepository.FactorRow;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@link TotpContract}. Behavior and stored format follow store-api's {@code MfaService} (SAD §12) so factors copied
 * by E07-T02 keep working. Never logs a secret, a code, or an otpauth URI; failures and locks are persisted even
 * though the call fails ({@code noRollbackFor}).
 */
@Service
class TotpService implements TotpContract {

  static final int MAX_FAILURES = 5;
  static final int RECOVERY_CODE_COUNT = 10;
  static final Duration ENROLLMENT_TTL = Duration.ofMinutes(10);
  static final Duration LOCK_TTL = Duration.ofMinutes(15);

  private static final String ENCRYPTED_SECRET = "encryptedSecret";
  private static final String ENROLLMENT_EXPIRES = "enrollmentExpiresAt";
  private static final String LAST_COUNTER = "lastCounter";
  private static final String FAILURE_COUNT = "failureCount";
  private static final String LOCKED_UNTIL = "lockedUntil";
  private static final String CHALLENGE_ID = "challengeId";

  private static final Logger log = LoggerFactory.getLogger(TotpService.class);
  private static final Logger audit = AuditLoggers.get("mfa", "factor");

  private final TotpFactorRepository factors;
  private final JsonMapper json;
  private final TotpCodec codec;

  TotpService(TotpFactorRepository factors, JsonMapper json,
      @Value("${iam.mfa.encryption-secret:}") String encryptionSecret) {
    this.factors = factors;
    this.json = json;
    this.codec = new TotpCodec(encryptionSecret);
  }

  @Override
  @Transactional
  public TotpEnrollment enroll(String authIdentityId) {
    log.debug("mfa.totp.enroll.start identity={}", LogSafe.id(authIdentityId));
    requireConfigured();
    lockIdentity(authIdentityId);
    Optional<FactorRow> existing = factors.lockActiveTotp(authIdentityId);
    if (existing.isPresent() && "enabled".equals(existing.get().status())) {
      log.info("mfa.enrollment.rejected status=409 reason=alreadyEnabled identity={}", LogSafe.id(authIdentityId));
      throw new ConflictException("An MFA factor is already enabled");
    }
    existing.ifPresent(row -> factors.softDelete(row.id()));
    String secret = TotpCodec.newSecret();
    OffsetDateTime expiresAt = now().plus(ENROLLMENT_TTL);
    ObjectNode metadata = json.createObjectNode();
    metadata.put(ENCRYPTED_SECRET, codec.encrypt(secret));
    metadata.put(ENROLLMENT_EXPIRES, expiresAt.toString());
    metadata.put(LAST_COUNTER, -1);
    metadata.put(FAILURE_COUNT, 0);
    String factorId = UUID.randomUUID().toString();
    factors.insertPending(factorId, authIdentityId, metadata.toString());
    log.info("mfa.enrollment.started identity={} factor={} replacedPending={}", LogSafe.id(authIdentityId),
        LogSafe.id(factorId), existing.isPresent());
    String label = URLEncoder.encode(authIdentityId, StandardCharsets.UTF_8);
    String uri = "otpauth://totp/MND%20Store:" + label + "?secret=" + secret
        + "&issuer=MND%20Store&algorithm=SHA1&digits=6&period=30";
    return new TotpEnrollment(factorId, secret, uri, expiresAt);
  }

  @Override
  @Transactional(noRollbackFor = ApiException.class)
  public RecoveryCodes confirmEnrollment(String authIdentityId, String factorId, String code) {
    requireConfigured();
    lockIdentity(authIdentityId);
    FactorRow factor = factors.lockById(factorId == null ? "" : factorId, authIdentityId)
        .filter(row -> "pending".equals(row.status())).orElseThrow(TotpService::invalid);
    ObjectNode metadata = read(factor.metadata());
    OffsetDateTime now = now();
    if (!now.isBefore(OffsetDateTime.parse(metadata.path(ENROLLMENT_EXPIRES).asText()))) {
      log.info("mfa.rejected status=410 reason=enrollmentExpired identity={} factor={}", LogSafe.id(authIdentityId),
          LogSafe.id(factor.id()));
      throw new GoneException("MFA enrollment has expired");
    }
    int failures = metadata.path(FAILURE_COUNT).asInt(0);
    if (failures >= MAX_FAILURES) {
      log.info("mfa.enrollment.rejected identity={} factor={} reason=tooManyFailures", LogSafe.id(authIdentityId),
          LogSafe.id(factor.id()));
      throw invalid();
    }
    long counter = TotpCodec.matchingCounter(codec.decrypt(metadata.path(ENCRYPTED_SECRET).asText()), code,
        now.toEpochSecond(), -1);
    if (counter < 0) {
      recordFailure(authIdentityId, factor, metadata, failures, now, "enrollment");
      log.info("mfa.enrollment.rejected identity={} factor={} reason=invalidCode failures={}",
          LogSafe.id(authIdentityId), LogSafe.id(factor.id()), failures + 1);
      throw invalid();
    }
    metadata.put(LAST_COUNTER, counter);
    metadata.put(FAILURE_COUNT, 0);
    factors.enable(factor.id(), metadata.toString());
    RecoveryCodes codes = replaceRecoveryCodes(authIdentityId, factor.id());
    audit.info("mfa.enrolled identity={} factor={} recoveryCodes={}", LogSafe.id(authIdentityId),
        LogSafe.id(factor.id()), codes.codes().size());
    return codes;
  }

  @Override
  @Transactional
  public RecoveryCodes rotateRecoveryCodes(String authIdentityId) {
    lockIdentity(authIdentityId);
    FactorRow factor = factors.lockActiveTotp(authIdentityId).filter(row -> "enabled".equals(row.status()))
        .orElseThrow(TotpService::invalid);
    RecoveryCodes codes = replaceRecoveryCodes(authIdentityId, factor.id());
    audit.info("mfa.recoveryCodes.rotated identity={} factor={} recoveryCodes={}", LogSafe.id(authIdentityId),
        LogSafe.id(factor.id()), codes.codes().size());
    return codes;
  }

  @Override
  @Transactional(noRollbackFor = ApiException.class)
  public void verifyLogin(String authIdentityId, String totpCode, String recoveryCode) {
    boolean hasTotp = totpCode != null && !totpCode.isBlank();
    boolean hasRecovery = recoveryCode != null && !recoveryCode.isBlank();
    if (hasTotp == hasRecovery) { // neither or both
      log.info("mfa.login.rejected identity={} reason=needsExactlyOneCode", LogSafe.id(authIdentityId));
      throw invalid();
    }
    requireConfigured();
    lockIdentity(authIdentityId);
    FactorRow factor = factors.lockActiveTotp(authIdentityId).filter(row -> "enabled".equals(row.status()))
        .orElseThrow(TotpService::invalid);
    ObjectNode metadata = read(factor.metadata());
    OffsetDateTime now = now();
    int failures = metadata.path(FAILURE_COUNT).asInt(0);
    if (isLocked(metadata, failures, now)) {
      log.warn("auth.mfa.failed identity={} factor={} reason=locked", LogSafe.id(authIdentityId), LogSafe.id(factor.id()));
      throw invalid();
    }
    boolean verified;
    if (hasTotp) {
      long accepted = TotpCodec.matchingCounter(codec.decrypt(metadata.path(ENCRYPTED_SECRET).asText()), totpCode,
          now.toEpochSecond(), metadata.path(LAST_COUNTER).asLong(-1));
      verified = accepted >= 0;
      if (verified) {
        metadata.put(LAST_COUNTER, accepted);
      }
    } else {
      verified = factors.consumeRecoveryCode(authIdentityId, TotpCodec.hashRecoveryCode(recoveryCode));
    }
    if (!verified) {
      log.warn("auth.mfa.failed identity={} factor={} reason=invalidCode kind={} failures={}", LogSafe.id(authIdentityId),
          LogSafe.id(factor.id()), hasTotp ? "totp" : "recoveryCode", failures + 1);
      recordFailure(authIdentityId, factor, metadata, failures, now, "login");
      throw invalid();
    }
    metadata.remove(CHALLENGE_ID);
    metadata.remove(FAILURE_COUNT);
    metadata.remove(LOCKED_UNTIL);
    factors.updateMetadata(factor.id(), metadata.toString());
    audit.info("auth.mfa.verified identity={} factor={} kind={}", LogSafe.id(authIdentityId), LogSafe.id(factor.id()),
        hasTotp ? "totp" : "recoveryCode");
  }

  @Override
  @Transactional
  public boolean removeFactors(String authIdentityId) {
    lockIdentity(authIdentityId);
    Optional<FactorRow> found = factors.lockActiveTotp(authIdentityId);
    found.ifPresent(row -> factors.softDelete(row.id()));
    factors.deleteRecoveryCodes(authIdentityId);
    boolean wasEnabled = found.filter(row -> "enabled".equals(row.status())).isPresent();
    audit.info("auth.mfa.removed identity={} enabled={}", LogSafe.id(authIdentityId), wasEnabled);
    return wasEnabled;
  }

  @Override
  @Transactional(noRollbackFor = ApiException.class)
  public boolean verifyStepUpCode(String authIdentityId, String totpCode) {
    requireConfigured();
    if (!factors.lockIdentity(authIdentityId)) {
      log.debug("mfa.stepUp.rejected identity={} reason=unknownIdentity", LogSafe.id(authIdentityId));
      return false;
    }
    Optional<FactorRow> found = factors.lockActiveTotp(authIdentityId).filter(row -> "enabled".equals(row.status()));
    if (found.isEmpty()) {
      log.debug("mfa.stepUp.rejected identity={} reason=noFactor", LogSafe.id(authIdentityId));
      return false;
    }
    FactorRow factor = found.get();
    ObjectNode metadata = read(factor.metadata());
    OffsetDateTime now = now();
    int failures = metadata.path(FAILURE_COUNT).asInt(0);
    if (isLocked(metadata, failures, now)) {
      log.warn("mfa.stepUp.rejected identity={} reason=locked", LogSafe.id(authIdentityId));
      return false;
    }
    long accepted = TotpCodec.matchingCounter(codec.decrypt(metadata.path(ENCRYPTED_SECRET).asText()), totpCode,
        now.toEpochSecond(), metadata.path(LAST_COUNTER).asLong(-1));
    if (accepted < 0) {
      log.warn("mfa.stepUp.rejected identity={} reason=invalidCode failures={}", LogSafe.id(authIdentityId), failures + 1);
      recordFailure(authIdentityId, factor, metadata, failures, now, "stepUp");
      return false;
    }
    metadata.put(LAST_COUNTER, accepted);
    metadata.remove(FAILURE_COUNT);
    metadata.remove(LOCKED_UNTIL);
    factors.updateMetadata(factor.id(), metadata.toString());
    log.info("mfa.stepUp.verified identity={}", LogSafe.id(authIdentityId));
    return true;
  }

  // ---- helpers --------------------------------------------------------------------------------

  private RecoveryCodes replaceRecoveryCodes(String authIdentityId, String factorId) {
    factors.deleteRecoveryCodes(authIdentityId);
    List<String> plain = new ArrayList<>();
    List<String> ids = new ArrayList<>();
    List<String> hashes = new ArrayList<>();
    for (int i = 0; i < RECOVERY_CODE_COUNT; i++) {
      String code = TotpCodec.newRecoveryCode();
      plain.add(code);
      ids.add(UUID.randomUUID().toString());
      hashes.add(TotpCodec.hashRecoveryCode(code));
    }
    factors.insertRecoveryCodes(authIdentityId, ids, hashes);
    return new RecoveryCodes(factorId, plain);
  }

  private void recordFailure(String authIdentityId, FactorRow factor, ObjectNode metadata, int failures,
      OffsetDateTime now, String context) {
    int next = failures + 1;
    metadata.put(FAILURE_COUNT, next);
    if (next >= MAX_FAILURES) {
      OffsetDateTime lockedUntil = now.plus(LOCK_TTL);
      metadata.put(LOCKED_UNTIL, lockedUntil.toString());
      log.warn("auth.mfa.locked identity={} factor={} context={} failures={} lockedUntil={}", LogSafe.id(authIdentityId),
          LogSafe.id(factor.id()), context, next, lockedUntil);
      audit.warn("auth.mfa.locked identity={} factor={} context={}", LogSafe.id(authIdentityId), LogSafe.id(factor.id()),
          context);
    }
    factors.updateMetadata(factor.id(), metadata.toString());
  }

  private boolean isLocked(ObjectNode metadata, int failures, OffsetDateTime now) {
    JsonNode until = metadata.path(LOCKED_UNTIL);
    return failures >= MAX_FAILURES && until.isTextual() && now.isBefore(OffsetDateTime.parse(until.asText()));
  }

  private void lockIdentity(String authIdentityId) {
    if (authIdentityId == null || !factors.lockIdentity(authIdentityId)) {
      log.info("mfa.rejected status=401 reason=unknownIdentity");
      throw invalid();
    }
  }

  private void requireConfigured() {
    if (!codec.configured()) {
      log.error("mfa.totp.notConfigured reason=encryptionSecretMissingOrShort");
      throw new ServiceUnavailableException("MFA enrollment is not configured");
    }
  }

  private ObjectNode read(String metadata) {
    JsonNode node = json.readTree(metadata);
    if (node instanceof ObjectNode object) {
      return object;
    }
    throw new IllegalStateException("MFA metadata must be a JSON object");
  }

  private static OffsetDateTime now() {
    return OffsetDateTime.now(ZoneOffset.UTC);
  }

  private static UnauthorizedException invalid() {
    return new UnauthorizedException("MFA verification failed");
  }
}
