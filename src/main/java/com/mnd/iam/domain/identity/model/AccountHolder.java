package com.mnd.iam.domain.identity.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * The cross-module identity handle {@code (provider_id, external_id)} that customers link to
 * (source SAD §4). Active rows are unique by that pair.
 */
@Entity
@Table(name = "account_holder")
public class AccountHolder extends AuditedSoftDeleteEntity {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(name = "provider_id", nullable = false, columnDefinition = "text")
  private String providerId;

  @Column(name = "external_id", nullable = false, columnDefinition = "text")
  private String externalId;

  @Column(columnDefinition = "text")
  private String email;

  /** {@code jsonb NOT NULL DEFAULT '{}'}: never null from Java either. */
  @JdbcTypeCode(SqlTypes.JSON)
  @Column(nullable = false)
  private String data = "{}";

  @JdbcTypeCode(SqlTypes.JSON)
  private String metadata;

  protected AccountHolder() {}

  public AccountHolder(String id, String providerId, String externalId) {
    this.id = id;
    this.providerId = providerId;
    this.externalId = externalId;
  }

  public String getId() {
    return id;
  }

  public String getProviderId() {
    return providerId;
  }

  public String getExternalId() {
    return externalId;
  }

  public String getEmail() {
    return email;
  }

  public void setEmail(String email) {
    this.email = email;
  }

  public String getData() {
    return data;
  }

  public void setData(String data) {
    this.data = data == null ? "{}" : data;
  }

  public String getMetadata() {
    return metadata;
  }

  public void setMetadata(String metadata) {
    this.metadata = metadata;
  }
}
