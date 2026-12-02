package com.mnd.iam.domain.mfa.service;

/** Read-only MFA state of an identity, for authorization decisions (platform codes need MFA, ADR-036). */
public interface MfaStatusContract {

  /** Whether the auth identity has an enabled, non-deleted MFA factor; false for a blank id. */
  boolean hasEnabledFactor(String authIdentityId);
}
