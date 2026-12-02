package com.mnd.iam.domain.mfa.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.OffsetDateTime;

/**
 * A verified contact of an identity (V001 {@code auth_verification}, read only here): the verified account phone is what a
 * phone step-up code goes to. Phone and email verification (writes) are E04-T03.
 */
@Entity
@Table(name = "auth_verification")
public class AuthVerification {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(name = "auth_identity_id", nullable = false, columnDefinition = "text")
  private String authIdentityId;

  @Column(name = "entity_id", nullable = false, columnDefinition = "text")
  private String entityId;

  @Column(name = "entity_type", nullable = false, columnDefinition = "text")
  private String entityType;

  @Column(name = "verified_at")
  private OffsetDateTime verifiedAt;

  @Column(name = "deleted_at")
  private OffsetDateTime deletedAt;

  protected AuthVerification() {}

  public String getEntityId() {
    return entityId;
  }
}
