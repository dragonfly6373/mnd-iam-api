package com.mnd.iam.domain.authentication.dto;

/** Request bodies of the identity-link routes (store-api ADR-049 D4). Strings are checked by the service. */
public final class IdentityLinkBodies {

  public static final int MAX_LENGTH = 4096;

  private IdentityLinkBodies() {}

  /** {@code POST /auth/identity-link}: the caller's own Zalo access token and a fresh phone token. */
  public record Request(String zaloAccessToken, String phoneToken) {
    @Override
    public String toString() {
      return "Request[tokens=[REDACTED]]";
    }
  }

  /** {@code POST /auth/identity-link/completion}: the code sent to the linked account's phone. */
  public record Completion(String challengeId, String code) {
    @Override
    public String toString() {
      return "Completion[challengeId=" + challengeId + ", code=[REDACTED]]";
    }
  }

  /** The answer of the completion: the Zalo sign-in now belongs to the existing account; sign in again. */
  public record Linked(boolean linked) {}
}
