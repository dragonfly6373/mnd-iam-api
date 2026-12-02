package com.mnd.iam.domain.mfa.model;

import com.mnd.iam.common.persistence.AuditedSoftDeleteEntity;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.dto.StepUpMethod;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.OffsetDateTime;

/** A step-up proof (V005 {@code auth_step_up_proof}, unchanged): only the SHA-256 hash of the token is stored. */
@Entity
@Table(name = "auth_step_up_proof")
public class AuthStepUpProof extends AuditedSoftDeleteEntity {

  @Id
  @Column(nullable = false, columnDefinition = "text")
  private String id;

  @Column(name = "auth_identity_id", nullable = false, columnDefinition = "text")
  private String authIdentityId;

  @Enumerated(EnumType.STRING)
  @Column(nullable = false, columnDefinition = "text")
  private StepUpAction action;

  @Column(name = "target_ref", nullable = false, columnDefinition = "text")
  private String targetRef;

  @Column(name = "proof_hash", nullable = false, columnDefinition = "text")
  private String proofHash;

  @Enumerated(EnumType.STRING)
  @Column(nullable = false, columnDefinition = "text")
  private StepUpMethod method;

  @Column(name = "otp_challenge_id", columnDefinition = "text")
  private String otpChallengeId;

  @Column(name = "expires_at", nullable = false)
  private OffsetDateTime expiresAt;

  @Column(name = "consumed_at")
  private OffsetDateTime consumedAt;

  protected AuthStepUpProof() {}

  public AuthStepUpProof(String id, String authIdentityId, StepUpAction action, String targetRef, String proofHash,
      StepUpMethod method, String otpChallengeId, OffsetDateTime createdAt, OffsetDateTime expiresAt) {
    this.id = id;
    this.authIdentityId = authIdentityId;
    this.action = action;
    this.targetRef = targetRef;
    this.proofHash = proofHash;
    this.method = method;
    this.otpChallengeId = otpChallengeId;
    this.expiresAt = expiresAt;
    setCreatedAt(createdAt);
  }

  public String getId() {
    return id;
  }

  public String getAuthIdentityId() {
    return authIdentityId;
  }

  public StepUpAction getAction() {
    return action;
  }

  public String getTargetRef() {
    return targetRef;
  }

  public StepUpMethod getMethod() {
    return method;
  }

  public OffsetDateTime getExpiresAt() {
    return expiresAt;
  }

  public OffsetDateTime getConsumedAt() {
    return consumedAt;
  }

  public void consume(OffsetDateTime at) {
    this.consumedAt = at;
  }
}
