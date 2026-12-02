package com.mnd.iam.domain.mfa.dto;

/** Request bodies of the phone-verification routes. Strings are checked by the service. */
public final class PhoneVerificationBodies {

  private PhoneVerificationBodies() {}

  /** {@code POST /auth/phone-verification}. */
  public record Request(String phoneNumber, PhoneKind kind) {}

  /** {@code POST /auth/phone-verification/completion}. */
  public record Completion(String challengeId, String code) {
    @Override
    public String toString() {
      return "Completion[challengeId=" + challengeId + ", code=[REDACTED]]";
    }
  }

  /** {@code POST /system/phone-verification/lookup}: does this identity own a verified phone of this kind. */
  public record Lookup(String authIdentityId, String phoneNumber, PhoneKind kind) {
    @Override
    public String toString() {
      return "Lookup[identity=" + authIdentityId + ", phone=[REDACTED], kind=" + kind + "]";
    }
  }

  /** The answer to a lookup: {@code phone} is null when {@code verified} is false. */
  public record LookupResult(boolean verified, VerifiedPhone phone) {}
}
