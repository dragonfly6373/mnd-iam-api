package com.mnd.iam.domain.mfa.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * An MFA factor of an auth identity (baseline table {@code auth_mfa_factor}). Only the columns E02-T02
 * reads are mapped; E04 maps the rest (provider metadata) when it builds the factor lifecycle.
 */
@Entity
@Table(name = "auth_mfa_factor")
public class AuthMfaFactor extends AuditedSoftDeleteEntity {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(name = "auth_identity_id", nullable = false, updatable = false, columnDefinition = "text")
  private String authIdentityId;

  @Column(nullable = false, columnDefinition = "text")
  private String status;

  protected AuthMfaFactor() {}

  public String getId() {
    return id;
  }

  public String getAuthIdentityId() {
    return authIdentityId;
  }

  public String getStatus() {
    return status;
  }
}
