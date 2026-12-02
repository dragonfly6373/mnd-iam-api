package com.mnd.iam.domain.apikey.dto;

/**
 * The answer to an introspection (plan P5-A, in the manner of RFC 7662): {@code active} and, only when active, the key id,
 * type, and creator ("key owner, not actor"). {@code reason} is {@code invalidApiKeyHeader} for a secret key presented in
 * {@code X-API-Key}; any other inactive answer carries no reason, so a caller learns nothing about why. A downstream may
 * cache the answer for {@code cacheTtlSeconds}: that bounds how long a revoked key keeps working there.
 */
public record ApiKeyIntrospection(boolean active, String keyId, ApiKeyType type, String creatorId, String reason,
    long cacheTtlSeconds) {

  public static ApiKeyIntrospection inactive(String reason, long cacheTtlSeconds) {
    return new ApiKeyIntrospection(false, null, null, null, reason, cacheTtlSeconds);
  }
}
