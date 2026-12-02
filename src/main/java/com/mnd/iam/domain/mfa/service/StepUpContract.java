package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.domain.mfa.dto.StepUpAction;

/**
 * Step-up for critical changes (store-api ADR-029 §2.6): a human session earns a short-lived,
 * single-use proof bound to one action and target, and the owning service consumes it before the
 * mutation. Only {@code consume} exists until E04-T05 builds the proof issuance.
 */
public interface StepUpContract {

  /**
   * Validates and consumes a proof in the caller's transaction. A missing, unknown, expired, used, or
   * mismatched proof fails with {@code 403} and is not consumed.
   */
  void consume(String authIdentityId, StepUpAction action, String targetRef, String proof);
}
