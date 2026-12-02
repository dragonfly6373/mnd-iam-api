package com.mnd.iam.domain.mfa.dto;

/** Request bodies of the step-up routes (store-api SAD §12). Strings are checked by the service. */
public final class StepUpBodies {

  private StepUpBodies() {}

  /** {@code POST /auth/step-up}: ask for a code at the verified account phone. */
  public record Request(StepUpAction action, String targetRef) {}

  /** {@code POST /auth/step-up/completion}: the code for a challenge. */
  public record Completion(String challengeId, String code) {
    @Override
    public String toString() {
      return "Completion[challengeId=" + challengeId + ", code=[REDACTED]]";
    }
  }

  /** {@code POST /auth/step-up/totp}: a TOTP code instead of a phone code. */
  public record Totp(StepUpAction action, String targetRef, String code) {
    @Override
    public String toString() {
      return "Totp[action=" + action + ", code=[REDACTED]]";
    }
  }

  /** {@code POST /system/step-up/consume}: a downstream service consumes a proof for the person it acts for (plan P4-A). */
  public record Consume(String authIdentityId, StepUpAction action, String targetRef, String proof) {
    @Override
    public String toString() {
      return "Consume[identity=" + authIdentityId + ", action=" + action + ", proof=[REDACTED]]";
    }
  }
}
