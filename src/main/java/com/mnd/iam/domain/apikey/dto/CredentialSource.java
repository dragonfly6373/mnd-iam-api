package com.mnd.iam.domain.apikey.dto;

/** Where a downstream service found a credential (ADR-053 D1-D3): the {@code X-API-Key} header or {@code Authorization: Bearer}. */
public enum CredentialSource {
  /** {@code X-API-Key} carries a publishable key only; a secret key there is refused. */
  API_KEY_HEADER,
  /** {@code Authorization: Bearer pk_…} or {@code sk_…}. */
  BEARER
}
