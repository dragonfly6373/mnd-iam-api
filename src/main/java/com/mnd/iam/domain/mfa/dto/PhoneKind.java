package com.mnd.iam.domain.mfa.dto;

/** What a verified phone is: the identity's account phone (one active owner) or a contact phone (may be shared). */
public enum PhoneKind {
  ACCOUNT("phone"),
  CONTACT("contact_phone");

  private final String entityType;

  PhoneKind(String entityType) {
    this.entityType = entityType;
  }

  /** The {@code auth_verification.entity_type} value (store-api's, kept for data copy). */
  public String entityType() {
    return entityType;
  }
}
