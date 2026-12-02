package com.mnd.iam.domain.apikey.service;

import com.mnd.iam.domain.apikey.dto.ApiKeyIntrospection;
import com.mnd.iam.domain.apikey.dto.ApiKeyPrincipal;
import com.mnd.iam.domain.apikey.dto.CredentialSource;
import com.mnd.iam.domain.apikey.dto.ApiKeyType;
import com.mnd.iam.domain.apikey.dto.ApiKeyView;
import com.mnd.iam.domain.apikey.dto.CreatedApiKey;
import java.util.List;
import java.util.Optional;

/**
 * API keys (store-api SAD §11; E05-T01). Credentials are {@code pk_<key-id>_<secret>} and {@code sk_<key-id>_<secret>};
 * the secret is 32 random bytes in URL-safe Base64 without padding and only a salted SHA-256 digest of it is stored. A
 * key authenticates a client application, not a person: its principal has no identity and no permission. The complete
 * credential, the secret, the salt, and the digest are never logged or listed.
 */
public interface ApiKeyContract {

  /**
   * Creates a key owned by {@code creatorId} and returns its complete credential, once.
   *
   * @throws com.mnd.iam.common.exception.BadRequestException ({@code 400}) for a blank or too long title or an unknown type
   * @throws com.mnd.iam.common.exception.ForbiddenException ({@code 403}) when the creator is not an active identity
   */
  CreatedApiKey create(String creatorId, String title, ApiKeyType type);

  /** The creator's keys, revoked ones included, with redacted credentials. */
  List<ApiKeyView> list(String creatorId);

  /**
   * Revokes a key the creator owns; repeating keeps the first revocation's metadata.
   *
   * @throws com.mnd.iam.common.exception.ResourceNotFoundException ({@code 404}) for an unknown key or another creator's
   */
  ApiKeyView revoke(String creatorId, String keyId);

  /**
   * Validates a bearer credential: the prefix and the stored type agree, the digest matches (constant time), the key is
   * neither revoked nor deleted, and its creator is an active identity. Writes {@code last_used_at} only on success, at
   * most once per 60 seconds. Empty for anything else (the reason is logged at {@code WARNING}, never the credential).
   */
  Optional<ApiKeyPrincipal> authenticate(String credential);

  /**
   * Whether the id is an active publishable key (not unknown, revoked, deleted, secret, or owned by a deleted creator).
   * It does not authenticate a credential and does not touch {@code last_used_at}.
   */
  boolean isActivePublishableKey(String keyId);

  /**
   * Introspection for a downstream service (plan P5-A): validates the credential like {@link #authenticate} and applies the
   * ADR-053 header rule (a secret key found in {@code X-API-Key} is refused with the reason {@code invalidApiKeyHeader}).
   * A missing source means {@link CredentialSource#BEARER}.
   */
  ApiKeyIntrospection introspect(String credential, CredentialSource source);
}
