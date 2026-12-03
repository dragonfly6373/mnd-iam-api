package com.mnd.iam.domain.mfa.dto;

/** What recording a provider-verified account phone did (store-api ADR-049 D3). */
public enum ProviderPhoneOutcome {
  /** The identity had no account phone and nobody else holds this one: it is now the verified account phone. */
  RECORDED,
  /** It already is the identity's verified account phone. */
  ALREADY_ACCOUNT_PHONE,
  /** The identity has another account phone; it is kept (a change needs {@code ACCOUNT_PHONE_CHANGE}). */
  DIFFERENT_PHONE_KEPT,
  /** Another active identity holds this phone: nothing is recorded; an identity link may be offered. */
  HELD_BY_OTHER
}
