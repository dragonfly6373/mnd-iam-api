package com.mnd.iam.domain.sso.dto;

/** Why everything an identity holds was revoked (E03-T07); the name goes to the audit line and the cutoff row. */
public enum RevocationReason {
  CREDENTIAL_CHANGED,
  MFA_CHANGED,
  ACCOUNT_PHONE_CHANGED,
  ACCOUNT_DEACTIVATED,
  IDENTITY_LINKED,
  ADMIN_ACTION,
  LOGOUT
}
