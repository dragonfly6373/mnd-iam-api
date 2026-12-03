package com.mnd.iam.domain.identity.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * Binds an upstream subject {@code (provider, entity_id)} to an auth identity. Unique by that pair
 * <b>including soft-deleted rows</b> (schema SAD §2), so a deleted binding is never re-inserted.
 * {@code entity_id} is a provider-side user id: never log it.
 */
@Entity
@Table(name = "provider_identity")
public class ProviderIdentity extends AuditedSoftDeleteEntity {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(name = "entity_id", nullable = false, columnDefinition = "text")
  private String entityId;

  @Column(nullable = false, columnDefinition = "text")
  private String provider;

  @ManyToOne(fetch = FetchType.LAZY, optional = false)
  @JoinColumn(name = "auth_identity_id", nullable = false)
  private AuthIdentity authIdentity;

  @JdbcTypeCode(SqlTypes.JSON)
  @Column(name = "user_metadata")
  private String userMetadata;

  @JdbcTypeCode(SqlTypes.JSON)
  @Column(name = "provider_metadata")
  private String providerMetadata;

  protected ProviderIdentity() {}

  public ProviderIdentity(String id, String provider, String entityId, AuthIdentity authIdentity) {
    this.id = id;
    this.provider = provider;
    this.entityId = entityId;
    this.authIdentity = authIdentity;
  }

  public String getId() {
    return id;
  }

  public String getEntityId() {
    return entityId;
  }

  public String getProvider() {
    return provider;
  }

  public AuthIdentity getAuthIdentity() {
    return authIdentity;
  }

  public String getUserMetadata() {
    return userMetadata;
  }

  public String getProviderMetadata() {
    return providerMetadata;
  }

  /** Active when neither this binding nor its auth identity is soft-deleted. */
  /** Re-points this binding at another auth identity (the identity link, store-api ADR-049 D4). */
  public void moveTo(AuthIdentity target) {
    this.authIdentity = target;
  }

  public boolean isActive() {
    return !isDeleted() && !authIdentity.isDeleted();
  }
}
