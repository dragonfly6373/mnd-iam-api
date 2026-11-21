package com.mnd.iam.domain.sso.model;

import com.mnd.iam.domain.sso.dto.SigningKeyState;
import com.mnd.iam.domain.sso.dto.SigningKeyView;
import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * A token signing key ({@code signing_key}, V009, E03-T02). The public JWK is plain JSON; the
 * private key exists here only as AES-256-GCM ciphertext. Lifecycle changes go through the
 * methods below so the {@code V009} CHECK constraints always hold.
 */
@Entity
@Table(name = "signing_key")
public class SigningKey {

  public static final String RS256 = "RS256";

  @Id
  @Column(nullable = false, updatable = false, columnDefinition = "text")
  private String kid;

  @Column(nullable = false, updatable = false, columnDefinition = "text")
  private String algorithm;

  @Convert(converter = SigningKeyStateConverter.class)
  @Column(nullable = false, columnDefinition = "text")
  private SigningKeyState state;

  @JdbcTypeCode(SqlTypes.JSON)
  @Column(name = "public_jwk", nullable = false, updatable = false, columnDefinition = "jsonb")
  private String publicJwk;

  @Column(name = "private_key_ciphertext", columnDefinition = "bytea")
  private byte[] privateKeyCiphertext;

  @Column(name = "kek_fingerprint", nullable = false, updatable = false, columnDefinition = "bytea")
  private byte[] kekFingerprint;

  @Column(name = "created_at", nullable = false, updatable = false)
  private Instant createdAt;

  @Column(name = "published_at", nullable = false, updatable = false)
  private Instant publishedAt;

  @Column(name = "activated_at")
  private Instant activatedAt;

  @Column(name = "rotation_due_at")
  private Instant rotationDueAt;

  @Column(name = "retired_at")
  private Instant retiredAt;

  @Column(name = "expires_at")
  private Instant expiresAt;

  @Column(name = "revoked_at")
  private Instant revokedAt;

  protected SigningKey() {}

  /** A new key in state {@code next}, published from {@code now}. */
  public static SigningKey next(String kid, String publicJwk, byte[] ciphertext, byte[] kekFingerprint, Instant now) {
    SigningKey key = new SigningKey();
    key.kid = kid;
    key.algorithm = RS256;
    key.state = SigningKeyState.NEXT;
    key.publicJwk = publicJwk;
    key.privateKeyCiphertext = ciphertext.clone();
    key.kekFingerprint = kekFingerprint.clone();
    key.createdAt = now;
    key.publishedAt = now;
    return key;
  }

  /** Makes this key the signing key until {@code rotationDueAt}. */
  public void activate(Instant now, Instant rotationDueAt) {
    this.state = SigningKeyState.ACTIVE;
    this.activatedAt = now;
    this.rotationDueAt = rotationDueAt;
  }

  /** Asks for this active key to be replaced at {@code dueAt} (never later than already due). */
  public void requestRotation(Instant dueAt) {
    if (rotationDueAt == null || dueAt.isBefore(rotationDueAt)) {
      this.rotationDueAt = dueAt;
    }
  }

  /** Stops signing; stays published until {@code expiresAt}. */
  public void retire(Instant now, Instant expiresAt) {
    this.state = SigningKeyState.RETIRED;
    this.retiredAt = now;
    this.expiresAt = expiresAt;
  }

  /** No longer published; the private key is deleted. */
  public void expire() {
    this.state = SigningKeyState.EXPIRED;
    this.privateKeyCiphertext = null;
  }

  /** Withdrawn at once; the private key is deleted. */
  public void revoke(Instant now) {
    this.state = SigningKeyState.REVOKED;
    this.revokedAt = now;
    this.privateKeyCiphertext = null;
  }

  public SigningKeyView toView() {
    return new SigningKeyView(kid, algorithm, state, createdAt, publishedAt, activatedAt, rotationDueAt, retiredAt,
        expiresAt, revokedAt);
  }

  public String getKid() {
    return kid;
  }

  public String getAlgorithm() {
    return algorithm;
  }

  public SigningKeyState getState() {
    return state;
  }

  public String getPublicJwk() {
    return publicJwk;
  }

  /** A copy of the ciphertext; null once expired or revoked. */
  public byte[] getPrivateKeyCiphertext() {
    return privateKeyCiphertext == null ? null : privateKeyCiphertext.clone();
  }

  public byte[] getKekFingerprint() {
    return kekFingerprint.clone();
  }

  public Instant getCreatedAt() {
    return createdAt;
  }

  public Instant getPublishedAt() {
    return publishedAt;
  }

  public Instant getActivatedAt() {
    return activatedAt;
  }

  public Instant getRotationDueAt() {
    return rotationDueAt;
  }

  public Instant getRetiredAt() {
    return retiredAt;
  }

  public Instant getExpiresAt() {
    return expiresAt;
  }

  public Instant getRevokedAt() {
    return revokedAt;
  }
}
