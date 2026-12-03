package com.mnd.iam.domain.apikey.service;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.apikey.dto.ApiKeyIntrospection;
import com.mnd.iam.domain.apikey.dto.ApiKeyPrincipal;
import com.mnd.iam.domain.apikey.dto.CredentialSource;
import com.mnd.iam.domain.apikey.dto.ApiKeyType;
import com.mnd.iam.domain.apikey.dto.ApiKeyView;
import com.mnd.iam.domain.apikey.dto.CreatedApiKey;
import com.mnd.iam.domain.apikey.model.ApiKey;
import com.mnd.iam.domain.apikey.repository.ApiKeyRepository;
import com.mnd.iam.domain.identity.service.UserLookupContract;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * {@link ApiKeyContract}. The stored {@code token} is the URL-safe Base64 (no padding) SHA-256 digest of the decoded 16-byte
 * salt followed by the 43-character secret segment as UTF-8 text; {@code salt} is URL-safe Base64 without padding too.
 * Confirmed by store-api's test vectors (IAM-REQ-2026-12-03-api-key-test-vector.ANSWER, pinned by
 * {@code ApiKeyDigestParityTest}). A credential is split at its first two underscores only: the secret alphabet
 * contains {@code _}.
 *
 * <p>Logging: {@code NOTICE} on {@code audit.apikey.key} for a created and a revoked key (ids and type only);
 * {@code WARNING} for a credential that does not authenticate (a reason and a sanitized key id); the credential, the
 * secret, the salt, and the digest are never logged.
 */
@Service
class ApiKeyService implements ApiKeyContract {

  static final int SECRET_BYTES = 32;
  static final int SALT_BYTES = 16;
  /** 32 bytes in URL-safe Base64 without padding. */
  static final int SECRET_LENGTH = 43;
  static final int MAX_TITLE = 255;

  private static final Logger log = LoggerFactory.getLogger(ApiKeyService.class);
  private static final Logger audit = AuditLoggers.get("apikey", "key");
  private static final SecureRandom RANDOM = new SecureRandom();

  private final ApiKeyRepository keys;
  private final UserLookupContract identities;

  private final long cacheTtlSeconds;

  ApiKeyService(ApiKeyRepository keys, UserLookupContract identities,
      @Value("${iam.api-keys.introspection-cache-ttl:PT1M}") java.time.Duration cacheTtl) {
    this.keys = keys;
    this.identities = identities;
    this.cacheTtlSeconds = Math.max(0, cacheTtl.toSeconds());
  }

  @Override
  @Transactional
  public CreatedApiKey create(String creatorId, String title, ApiKeyType type) {
    if (type == null) {
      throw new BadRequestException("The key type must be publishable or secret");
    }
    String trimmed = title == null ? "" : title.trim();
    if (trimmed.isEmpty() || trimmed.length() > MAX_TITLE) {
      throw new BadRequestException("A title of 1 to " + MAX_TITLE + " characters is required");
    }
    if (creatorId == null || !identities.isActiveAuthIdentity(creatorId)) {
      log.info("apikey.create.rejected status=403 reason=creatorInactive");
      throw new ForbiddenException("The creator is not an active identity");
    }
    String id = UUID.randomUUID().toString();
    String secret = randomUrlSafe(SECRET_BYTES);
    byte[] salt = new byte[SALT_BYTES];
    RANDOM.nextBytes(salt);
    String credential = type.prefix() + "_" + id + "_" + secret;
    String redacted = type.prefix() + "_" + id.substring(0, 8) + "_********";
    ApiKey saved = keys.saveAndFlush(new ApiKey(id, digest(salt, secret),
        Base64.getUrlEncoder().withoutPadding().encodeToString(salt), redacted,
        trimmed, type.stored(), creatorId));
    audit.info("key.created key={} type={} creator={}", id, type, LogSafe.id(creatorId));
    return new CreatedApiKey(id, credential, type, trimmed, redacted, saved.getCreatedAt());
  }

  @Override
  @Transactional(readOnly = true)
  public List<ApiKeyView> list(String creatorId) {
    return keys.findByCreatedByAndDeletedAtIsNullOrderByCreatedAtDesc(creatorId).stream().map(ApiKeyService::view).toList();
  }

  @Override
  @Transactional
  public ApiKeyView revoke(String creatorId, String keyId) {
    ApiKey key = keys.findOwnedForUpdate(keyId, creatorId).orElseThrow(() -> {
      log.info("apikey.revoke.rejected status=404 key={}", LogSafe.id(keyId));
      return new ResourceNotFoundException("API key not found");
    });
    if (key.revoke(creatorId, OffsetDateTime.now(ZoneOffset.UTC))) {
      keys.saveAndFlush(key);
      audit.info("key.revoked key={} type={} creator={}", key.getId(), key.getType(), LogSafe.id(creatorId));
    }
    return view(key);
  }

  @Override
  @Transactional
  public Optional<ApiKeyPrincipal> authenticate(String credential) {
    Parsed parsed = Parsed.of(credential);
    if (parsed == null) {
      reject("malformed", null);
      return Optional.empty();
    }
    Optional<ApiKey> found = keys.findByIdAndDeletedAtIsNull(parsed.id());
    if (found.isEmpty()) {
      reject("unknown", parsed.id());
      return Optional.empty();
    }
    ApiKey key = found.get();
    byte[] salt;
    try {
      salt = Base64.getUrlDecoder().decode(key.getSalt());
    } catch (IllegalArgumentException corrupted) {
      log.error("apikey.auth.corrupted key={}", LogSafe.id(parsed.id()));
      return Optional.empty();
    }
    boolean matches = MessageDigest.isEqual(digest(salt, parsed.secret()).getBytes(StandardCharsets.US_ASCII),
        key.getToken().getBytes(StandardCharsets.US_ASCII));
    if (!matches) {
      reject("mismatch", parsed.id());
    } else if (!parsed.type().stored().equals(key.getType())) {
      reject("typeMismatch", parsed.id());
    } else if (key.getRevokedAt() != null) {
      reject("revoked", parsed.id());
    } else if (!identities.isActiveAuthIdentity(key.getCreatedBy())) {
      reject("creatorInactive", parsed.id());
    } else {
      keys.touchLastUsed(key.getId());
      return Optional.of(new ApiKeyPrincipal(key.getId(), parsed.type(), key.getCreatedBy()));
    }
    return Optional.empty();
  }

  @Override
  @Transactional(readOnly = true)
  public boolean isActivePublishableKey(String keyId) {
    if (keyId == null || keyId.isBlank()) {
      return false;
    }
    return keys.findByIdAndDeletedAtIsNull(keyId.trim())
        .filter(key -> ApiKeyType.PUBLISHABLE.stored().equals(key.getType()) && key.getRevokedAt() == null)
        .map(key -> identities.isActiveAuthIdentity(key.getCreatedBy())).orElse(false);
  }

  @Override
  @Transactional
  public ApiKeyIntrospection introspect(String credential, CredentialSource source) {
    Optional<ApiKeyPrincipal> principal = authenticate(credential);
    if (principal.isEmpty()) {
      return ApiKeyIntrospection.inactive(null, cacheTtlSeconds);
    }
    ApiKeyPrincipal key = principal.get();
    if (source == CredentialSource.API_KEY_HEADER && key.type() == ApiKeyType.SECRET) {
      log.warn("apikey.introspection.rejected reason=invalidApiKeyHeader key={}", LogSafe.id(key.keyId()));
      return ApiKeyIntrospection.inactive("invalidApiKeyHeader", cacheTtlSeconds);
    }
    return new ApiKeyIntrospection(true, key.keyId(), key.type(), key.creatorId(), null, cacheTtlSeconds);
  }

  private static void reject(String reason, String keyId) {
    log.warn("apikey.auth.rejected reason={} key={}", reason, keyId == null ? "-" : LogSafe.id(keyId));
  }

  private static ApiKeyView view(ApiKey key) {
    return new ApiKeyView(key.getId(), key.getTitle(), ApiKeyType.fromStored(key.getType()), key.getRedacted(),
        key.getLastUsedAt(), key.getCreatedAt(), key.getRevokedAt());
  }

  private static String randomUrlSafe(int bytes) {
    byte[] raw = new byte[bytes];
    RANDOM.nextBytes(raw);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
  }

  /** {@code Base64Url-no-padding(SHA-256(salt || secret))}. */
  static String digest(byte[] salt, String secret) {
    try {
      MessageDigest sha = MessageDigest.getInstance("SHA-256");
      sha.update(salt);
      sha.update(secret.getBytes(StandardCharsets.UTF_8));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(sha.digest());
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is unavailable", e);
    }
  }

  /** A credential split into type, key id, and secret; null when it does not have the shape. */
  record Parsed(ApiKeyType type, String id, String secret) {

    @Override
    public String toString() {
      return "Parsed[type=" + type + ", id=" + id + ", secret=[REDACTED]]";
    }

    static Parsed of(String credential) {
      if (credential == null || credential.length() > 512) {
        return null;
      }
      for (ApiKeyType type : ApiKeyType.values()) {
        String prefix = type.prefix() + "_";
        if (credential.startsWith(prefix)) {
          String rest = credential.substring(prefix.length());
          int separator = rest.indexOf('_');
          if (separator < 1 || rest.length() - separator - 1 != SECRET_LENGTH) {
            return null;
          }
          return new Parsed(type, rest.substring(0, separator), rest.substring(separator + 1));
        }
      }
      return null;
    }
  }
}
