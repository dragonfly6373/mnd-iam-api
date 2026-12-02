package com.mnd.iam.domain.mfa.dto;

import java.time.OffsetDateTime;

/** A step-up proof as returned once to its owner: the raw token, what it is for, and when it ends. */
public record StepUpProof(String stepUpToken, StepUpAction action, String targetRef, StepUpMethod method, OffsetDateTime expiresAt) {

  @Override
  public String toString() {
    return "StepUpProof[stepUpToken=[REDACTED], action=" + action + ", method=" + method + ", expiresAt=" + expiresAt + "]";
  }
}
