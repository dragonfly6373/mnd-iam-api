package com.mnd.iam.domain.mfa.service;

/** Trusted devices of an identity (store-api ADR-029 D2, D7); E04-T04 adds sign-in checks and management. */
public interface TrustedDeviceContract {

  /**
   * Revokes every trusted device of the identity: an account-phone change or a credential reset (ADR-029 D7).
   * Idempotent; returns how many were revoked. Runs in the caller's transaction when there is one.
   */
  int revokeAll(String authIdentityId, String reason);
}
