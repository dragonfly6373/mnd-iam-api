package com.mnd.iam.domain.apikey.dto;

/** Request bodies of the machine routes under {@code /system/api-keys}. */
public final class ApiKeyIntrospectionBodies {

  private ApiKeyIntrospectionBodies() {}

  /** {@code POST /system/api-keys/introspection}: the credential travels in the body, never in a URL. */
  public record Introspect(String credential, CredentialSource source) {
    @Override
    public String toString() {
      return "Introspect[credential=[REDACTED], source=" + source + "]";
    }
  }

  /** {@code GET /system/api-keys/{keyId}/active-publishable}. */
  public record ActivePublishable(boolean active) {}
}
