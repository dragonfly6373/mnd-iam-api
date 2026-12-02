package com.mnd.iam.domain.mfa.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import com.mnd.iam.domain.mfa.dto.OtpPurpose;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.OffsetDateTime;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * One OTP send (V003 {@code auth_otp_challenge}, unchanged). Only the HMAC of the code is stored. Rows are never
 * hard-deleted: superseded or failed sends are soft-deleted and still count toward the rate limits.
 */
@Entity
@Table(name = "auth_otp_challenge")
public class AuthOtpChallenge extends AuditedSoftDeleteEntity {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(name = "auth_identity_id", nullable = false, columnDefinition = "text")
  private String authIdentityId;

  @Enumerated(EnumType.STRING)
  @Column(nullable = false, columnDefinition = "text")
  private OtpPurpose purpose;

  @Column(name = "phone_e164", nullable = false, columnDefinition = "text")
  private String phoneE164;

  @JdbcTypeCode(SqlTypes.JSON)
  @Column(nullable = false)
  private String binding;

  @Column(name = "code_hash", nullable = false, columnDefinition = "text")
  private String codeHash;

  @Column(name = "attempt_count", nullable = false)
  private int attemptCount;

  @Column(name = "expires_at", nullable = false)
  private OffsetDateTime expiresAt;

  @Column(name = "consumed_at")
  private OffsetDateTime consumedAt;

  @Column(nullable = false, columnDefinition = "text")
  private String channel;

  @Column(name = "provider_message_id", columnDefinition = "text")
  private String providerMessageId;

  protected AuthOtpChallenge() {}

  public AuthOtpChallenge(String id, String authIdentityId, OtpPurpose purpose, String phoneE164, String binding,
      String codeHash, String channel, OffsetDateTime createdAt, OffsetDateTime expiresAt) {
    this.id = id;
    this.authIdentityId = authIdentityId;
    this.purpose = purpose;
    this.phoneE164 = phoneE164;
    this.binding = binding;
    this.codeHash = codeHash;
    this.channel = channel;
    this.expiresAt = expiresAt;
    setCreatedAt(createdAt);
  }

  public String getId() {
    return id;
  }

  public String getAuthIdentityId() {
    return authIdentityId;
  }

  public OtpPurpose getPurpose() {
    return purpose;
  }

  public String getPhoneE164() {
    return phoneE164;
  }

  public String getBinding() {
    return binding;
  }

  public String getCodeHash() {
    return codeHash;
  }

  public int getAttemptCount() {
    return attemptCount;
  }

  public OffsetDateTime getExpiresAt() {
    return expiresAt;
  }

  public OffsetDateTime getConsumedAt() {
    return consumedAt;
  }

  public void recordFailedAttempt() {
    this.attemptCount++;
  }

  public void consume(OffsetDateTime at) {
    this.consumedAt = at;
  }

  public void recordDelivery(String providerMessageId) {
    this.providerMessageId = providerMessageId;
  }
}
