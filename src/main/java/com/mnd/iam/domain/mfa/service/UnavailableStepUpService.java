package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Fail-closed {@link StepUpContract} until E04-T05 issues proofs: every proof is refused, so a change
 * that needs step-up cannot happen yet. ASSUMPTION (needs user confirmation): refusing is safer than
 * skipping the check; the platform role grant over HTTP is unusable until E04-T05 replaces this class.
 */
@Service
class UnavailableStepUpService implements StepUpContract {

  private static final Logger log = LoggerFactory.getLogger(UnavailableStepUpService.class);

  @Override
  public void consume(String authIdentityId, StepUpAction action, String targetRef, String proof) {
    // A refused step-up is a rejected security-relevant input (CONTEXT §1, WARNING). Never log the proof or target.
    log.warn("mfa.stepUp.refused action={} reason=issuanceNotBuilt", action);
    throw new ForbiddenException("A step-up proof is required and step-up is not available yet");
  }
}
