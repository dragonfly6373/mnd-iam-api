package com.mnd.iam.domain.apikey.dto;

/**
 * The kind of an API key (store-api SAD §11). The credential prefix and the stored {@code type} column must agree. A
 * publishable key is public by design (embedded in storefront code); a secret key has no store scope (ADR-038 D8).
 */
public enum ApiKeyType {
  PUBLISHABLE("pk", "publishable"),
  SECRET("sk", "secret");

  private final String prefix;
  private final String stored;

  ApiKeyType(String prefix, String stored) {
    this.prefix = prefix;
    this.stored = stored;
  }

  /** {@code pk} or {@code sk}, without the underscore. */
  public String prefix() {
    return prefix;
  }

  /** The value of {@code api_key.type}. */
  public String stored() {
    return stored;
  }

  public static ApiKeyType fromStored(String value) {
    for (ApiKeyType type : values()) {
      if (type.stored.equals(value)) {
        return type;
      }
    }
    throw new IllegalArgumentException("Unknown API key type");
  }

  public static ApiKeyType fromRequest(String value) {
    if (value == null) {
      return null;
    }
    for (ApiKeyType type : values()) {
      if (type.stored.equalsIgnoreCase(value.trim())) {
        return type;
      }
    }
    return null;
  }
}
