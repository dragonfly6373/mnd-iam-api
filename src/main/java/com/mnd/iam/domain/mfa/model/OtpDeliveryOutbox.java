package com.mnd.iam.domain.mfa.model;

import com.mnd.iam.common.persistence.Auditable;
import com.mnd.iam.common.persistence.AuditTimestampListener;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.OffsetDateTime;

/** The delivery ledger of one challenge (V013 {@code otp_delivery_outbox}). It never holds a code. */
@Entity
@Table(name = "otp_delivery_outbox")
@EntityListeners(AuditTimestampListener.class)
public class OtpDeliveryOutbox implements Auditable {

  /** Row states. */
  public static final String PENDING = "PENDING";
  public static final String SENT = "SENT";
  public static final String FAILED = "FAILED";
  public static final String ABANDONED = "ABANDONED";

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(name = "challenge_id", nullable = false, columnDefinition = "text")
  private String challengeId;

  @Column(nullable = false, columnDefinition = "text")
  private String channel;

  @Column(nullable = false, columnDefinition = "text")
  private String adapter;

  @Column(nullable = false, columnDefinition = "text")
  private String status;

  @Column(nullable = false)
  private int attempts;

  @Column(name = "failure_class", columnDefinition = "text")
  private String failureClass;

  @Column(name = "sent_at")
  private OffsetDateTime sentAt;

  @Column(name = "created_at", nullable = false)
  private OffsetDateTime createdAt;

  @Column(name = "updated_at", nullable = false)
  private OffsetDateTime updatedAt;

  protected OtpDeliveryOutbox() {}

  public OtpDeliveryOutbox(String id, String challengeId, String channel, String adapter) {
    this.id = id;
    this.challengeId = challengeId;
    this.channel = channel;
    this.adapter = adapter;
    this.status = PENDING;
  }

  public String getId() {
    return id;
  }

  public String getChallengeId() {
    return challengeId;
  }

  public String getStatus() {
    return status;
  }

  public int getAttempts() {
    return attempts;
  }

  public String getFailureClass() {
    return failureClass;
  }

  public void markSent(OffsetDateTime at) {
    this.status = SENT;
    this.attempts++;
    this.sentAt = at;
  }

  public void markFailed(String failureClass) {
    this.status = FAILED;
    this.attempts++;
    this.failureClass = failureClass;
  }

  public void markAbandoned() {
    this.status = ABANDONED;
  }

  @Override
  public OffsetDateTime getCreatedAt() {
    return createdAt;
  }

  @Override
  public void setCreatedAt(OffsetDateTime createdAt) {
    this.createdAt = createdAt;
  }

  @Override
  public OffsetDateTime getUpdatedAt() {
    return updatedAt;
  }

  @Override
  public void setUpdatedAt(OffsetDateTime updatedAt) {
    this.updatedAt = updatedAt;
  }
}
