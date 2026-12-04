package com.mnd.iam.domain.mfa.repository;

import java.time.OffsetDateTime;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.stereotype.Repository;

/**
 * SQL for email verifications in the baseline table {@code auth_verification} (V001; E04-T03 email part). A row is
 * {@code entity_type = 'email'}, {@code entity_id} the lower-cased address, {@code code_provider} the delivery adapter,
 * {@code verified_at} null until the code is accepted; {@code metadata} holds {@code codeHmac}, {@code expiresAt}, and
 * {@code failedAttempts}.
 */
@Repository
public class EmailVerificationRepository {

  /** One verification row. */
  public record Row(String id, String authIdentityId, String email, OffsetDateTime verifiedAt, String metadata) {}

  private final JdbcOperations jdbc;

  EmailVerificationRepository(JdbcOperations jdbc) {
    this.jdbc = jdbc;
  }

  /** Serializes requests for one identity and address until the transaction ends. */
  public void lock(String authIdentityId, String email) {
    jdbc.queryForObject("SELECT pg_advisory_xact_lock(hashtext(?))", Object.class,
        "email-verification:" + authIdentityId + ":" + email);
  }

  public boolean identityIsActive(String authIdentityId) {
    return !jdbc.queryForList("SELECT id FROM auth_identity WHERE id = ? AND deleted_at IS NULL", authIdentityId).isEmpty();
  }

  public boolean isVerified(String authIdentityId, String email) {
    Integer count = jdbc.queryForObject("SELECT count(*) FROM auth_verification WHERE auth_identity_id = ? AND entity_id = ? "
        + "AND entity_type = 'email' AND verified_at IS NOT NULL AND deleted_at IS NULL", Integer.class, authIdentityId, email);
    return count != null && count > 0;
  }

  /**
   * The identity's most recently verified address, or empty (E07-T06, user decision 2026-12-04: the phone-OTP fallback
   * email). Reads only {@code auth_verification}; the caller must never log the value.
   */
  public Optional<String> findLatestVerifiedEmail(String authIdentityId) {
    return jdbc.query("SELECT entity_id FROM auth_verification WHERE auth_identity_id = ? AND entity_type = 'email' "
        + "AND verified_at IS NOT NULL AND deleted_at IS NULL ORDER BY verified_at DESC, id LIMIT 1",
        (rs, i) -> rs.getString(1), authIdentityId).stream().findFirst();
  }

  /** When the latest code for this pair was requested, soft-deleted rows included. */
  public Optional<OffsetDateTime> latestRequestedAt(String authIdentityId, String email) {
    return jdbc.query("SELECT max(requested_at) FROM auth_verification WHERE auth_identity_id = ? AND entity_id = ? "
        + "AND entity_type = 'email'", (rs, i) -> rs.getObject(1, OffsetDateTime.class), authIdentityId, email)
        .stream().filter(java.util.Objects::nonNull).findFirst();
  }

  /** How many codes the identity requested since {@code since}, soft-deleted rows included. */
  public int countRequestedSince(String authIdentityId, OffsetDateTime since) {
    Integer count = jdbc.queryForObject("SELECT count(*) FROM auth_verification WHERE auth_identity_id = ? "
        + "AND entity_type = 'email' AND requested_at > ?", Integer.class, authIdentityId, since);
    return count == null ? 0 : count;
  }

  /** Supersedes the pair's unverified rows. */
  public void softDeletePending(String authIdentityId, String email) {
    jdbc.update("UPDATE auth_verification SET deleted_at = now(), updated_at = now() WHERE auth_identity_id = ? "
        + "AND entity_id = ? AND entity_type = 'email' AND verified_at IS NULL AND deleted_at IS NULL", authIdentityId, email);
  }

  public void insertPending(String id, String authIdentityId, String email, String adapter, String metadataJson) {
    jdbc.update("INSERT INTO auth_verification (id, auth_identity_id, entity_id, entity_type, code_provider, requested_at, "
        + "metadata) VALUES (?, ?, ?, 'email', ?, now(), ?::jsonb)", id, authIdentityId, email, adapter, metadataJson);
  }

  public void softDelete(String id) {
    jdbc.update("UPDATE auth_verification SET deleted_at = now(), updated_at = now() WHERE id = ?", id);
  }

  /** The identity's active email row, locked. */
  public Optional<Row> lockById(String id, String authIdentityId) {
    return jdbc.query("SELECT id, auth_identity_id, entity_id, verified_at, metadata::text FROM auth_verification "
        + "WHERE id = ? AND auth_identity_id = ? AND entity_type = 'email' AND deleted_at IS NULL FOR UPDATE",
        (rs, i) -> new Row(rs.getString(1), rs.getString(2), rs.getString(3), rs.getObject(4, OffsetDateTime.class),
            rs.getString(5)), id, authIdentityId).stream().findFirst();
  }

  public void updateMetadata(String id, String metadataJson) {
    jdbc.update("UPDATE auth_verification SET metadata = ?::jsonb, updated_at = now() WHERE id = ?", metadataJson, id);
  }

  /** Marks the row verified and drops the code digest. */
  public void markVerified(String id, String metadataJson) {
    jdbc.update("UPDATE auth_verification SET verified_at = now(), metadata = ?::jsonb, updated_at = now() WHERE id = ?",
        metadataJson, id);
  }
}
