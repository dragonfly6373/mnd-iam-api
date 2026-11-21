package com.mnd.iam.domain.identity.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * The principal: every person who signs in has one. Its id is also the {@code user.id} of staff
 * and the {@code sub} of issued tokens (ADR-001 D16). Credentials and factors hang off it with
 * hard-delete cascades; deactivation is a soft delete.
 */
@Entity
@Table(name = "auth_identity")
public class AuthIdentity extends AuditedSoftDeleteEntity {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  /** Provenance only (how the identity was created); never email, subject, or names. */
  @JdbcTypeCode(SqlTypes.JSON)
  @Column(name = "app_metadata")
  private String appMetadata;

  protected AuthIdentity() {}

  public AuthIdentity(String id, String appMetadata) {
    this.id = id;
    this.appMetadata = appMetadata;
  }

  public String getId() {
    return id;
  }

  public String getAppMetadata() {
    return appMetadata;
  }
}
