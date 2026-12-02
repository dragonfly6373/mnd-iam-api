package com.mnd.iam.domain.rbac.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.OffsetDateTime;

/**
 * A staff invitation (V001 {@code invite}, unchanged). {@code token} holds only the SHA-256 digest of the raw token
 * (store-api SAD §10); an accepted invite is flagged and soft-deleted, a replaced one only soft-deleted.
 */
@Entity
@Table(name = "invite")
public class Invite extends AuditedSoftDeleteEntity {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(nullable = false, columnDefinition = "text")
  private String email;

  @Column(nullable = false)
  private boolean accepted;

  @Column(nullable = false, columnDefinition = "text")
  private String token;

  @Column(name = "expires_at", nullable = false)
  private OffsetDateTime expiresAt;

  protected Invite() {}

  public Invite(String id, String email, String tokenDigest, OffsetDateTime expiresAt) {
    this.id = id;
    this.email = email;
    this.token = tokenDigest;
    this.expiresAt = expiresAt;
  }

  public String getId() {
    return id;
  }

  public String getEmail() {
    return email;
  }

  public boolean isAccepted() {
    return accepted;
  }

  public OffsetDateTime getExpiresAt() {
    return expiresAt;
  }

  public void markAccepted() {
    this.accepted = true;
  }
}
