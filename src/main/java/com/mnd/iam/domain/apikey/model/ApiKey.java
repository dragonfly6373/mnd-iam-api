package com.mnd.iam.domain.apikey.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.OffsetDateTime;

/** An API key (V001 {@code api_key}): the salted SHA-256 digest of the secret, never the secret. */
@Entity
@Table(name = "api_key")
public class ApiKey extends AuditedSoftDeleteEntity {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(nullable = false, columnDefinition = "text")
  private String token;

  @Column(nullable = false, columnDefinition = "text")
  private String salt;

  @Column(nullable = false, columnDefinition = "text")
  private String redacted;

  @Column(nullable = false, columnDefinition = "text")
  private String title;

  @Column(nullable = false, columnDefinition = "text")
  private String type;

  @Column(name = "last_used_at")
  private OffsetDateTime lastUsedAt;

  @Column(name = "created_by", nullable = false, columnDefinition = "text")
  private String createdBy;

  @Column(name = "revoked_by", columnDefinition = "text")
  private String revokedBy;

  @Column(name = "revoked_at")
  private OffsetDateTime revokedAt;

  protected ApiKey() {}

  public ApiKey(String id, String token, String salt, String redacted, String title, String type, String createdBy) {
    this.id = id;
    this.token = token;
    this.salt = salt;
    this.redacted = redacted;
    this.title = title;
    this.type = type;
    this.createdBy = createdBy;
  }

  public String getId() {
    return id;
  }

  public String getToken() {
    return token;
  }

  public String getSalt() {
    return salt;
  }

  public String getRedacted() {
    return redacted;
  }

  public String getTitle() {
    return title;
  }

  public String getType() {
    return type;
  }

  public OffsetDateTime getLastUsedAt() {
    return lastUsedAt;
  }

  public String getCreatedBy() {
    return createdBy;
  }

  public OffsetDateTime getRevokedAt() {
    return revokedAt;
  }

  /** Revokes once: a repeat keeps the original who and when. */
  public boolean revoke(String by, OffsetDateTime at) {
    if (revokedAt != null) {
      return false;
    }
    revokedAt = at;
    revokedBy = by;
    return true;
  }
}
