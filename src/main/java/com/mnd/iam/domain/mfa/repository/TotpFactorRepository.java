package com.mnd.iam.domain.mfa.repository;

import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.stereotype.Repository;

/**
 * SQL for TOTP factors and recovery codes in the baseline tables {@code auth_mfa_factor} and
 * {@code auth_mfa_recovery_code}. Rows are written in the format of store-api's {@code MfaService} so copied
 * factors keep working (E07-T02); the metadata JSON keys are {@code encryptedSecret}, {@code enrollmentExpiresAt},
 * {@code lastCounter}, {@code failureCount}, {@code lockedUntil}, {@code challengeId}.
 */
@Repository
public class TotpFactorRepository {

  /** A factor row with its metadata JSON. */
  public record FactorRow(String id, String status, String metadata) {}

  private final JdbcOperations jdbc;

  TotpFactorRepository(JdbcOperations jdbc) {
    this.jdbc = jdbc;
  }

  /** Locks the active identity row (the first lock of every MFA operation); false when it does not exist. */
  public boolean lockIdentity(String authIdentityId) {
    return !jdbc.queryForList("SELECT id FROM auth_identity WHERE id = ? AND deleted_at IS NULL FOR UPDATE",
        authIdentityId).isEmpty();
  }

  /** The pending or enabled TOTP factor of the identity, locked. */
  public Optional<FactorRow> lockActiveTotp(String authIdentityId) {
    return jdbc.query("SELECT id, status, metadata::text FROM auth_mfa_factor WHERE auth_identity_id = ? "
        + "AND provider = 'totp' AND status IN ('pending', 'enabled') AND deleted_at IS NULL FOR UPDATE",
        (rs, n) -> new FactorRow(rs.getString(1), rs.getString(2), rs.getString(3)), authIdentityId)
        .stream().findFirst();
  }

  public Optional<FactorRow> lockById(String factorId, String authIdentityId) {
    return jdbc.query("SELECT id, status, metadata::text FROM auth_mfa_factor WHERE id = ? AND auth_identity_id = ? "
        + "AND provider = 'totp' AND deleted_at IS NULL FOR UPDATE",
        (rs, n) -> new FactorRow(rs.getString(1), rs.getString(2), rs.getString(3)), factorId, authIdentityId)
        .stream().findFirst();
  }

  public void softDelete(String factorId) {
    jdbc.update("UPDATE auth_mfa_factor SET deleted_at = now(), updated_at = now() WHERE id = ?", factorId);
  }

  public void insertPending(String factorId, String authIdentityId, String metadataJson) {
    jdbc.update("INSERT INTO auth_mfa_factor (id, auth_identity_id, provider, status, metadata) "
        + "VALUES (?, ?, 'totp', 'pending', ?::jsonb)", factorId, authIdentityId, metadataJson);
  }

  public void updateMetadata(String factorId, String metadataJson) {
    jdbc.update("UPDATE auth_mfa_factor SET metadata = ?::jsonb, updated_at = now() WHERE id = ?", metadataJson,
        factorId);
  }

  public void enable(String factorId, String metadataJson) {
    jdbc.update("UPDATE auth_mfa_factor SET status = 'enabled', metadata = ?::jsonb, updated_at = now() WHERE id = ?",
        metadataJson, factorId);
  }

  /** Soft-deletes every active recovery code of the identity. */
  public void deleteRecoveryCodes(String authIdentityId) {
    jdbc.update("UPDATE auth_mfa_recovery_code SET deleted_at = now(), updated_at = now() "
        + "WHERE auth_identity_id = ? AND deleted_at IS NULL", authIdentityId);
  }

  public void insertRecoveryCodes(String authIdentityId, List<String> ids, List<String> hashes) {
    for (int i = 0; i < ids.size(); i++) {
      jdbc.update("INSERT INTO auth_mfa_recovery_code (id, auth_identity_id, code_hash) VALUES (?, ?, ?)",
          ids.get(i), authIdentityId, hashes.get(i));
    }
  }

  /** Consumes one recovery code in a single statement (the row lock makes concurrent use single-shot). */
  public boolean consumeRecoveryCode(String authIdentityId, String codeHash) {
    return jdbc.update("UPDATE auth_mfa_recovery_code SET deleted_at = now(), updated_at = now() "
        + "WHERE auth_identity_id = ? AND code_hash = ? AND deleted_at IS NULL", authIdentityId, codeHash) > 0;
  }

  public int countRecoveryCodes(String authIdentityId) {
    Integer count = jdbc.queryForObject(
        "SELECT count(*) FROM auth_mfa_recovery_code WHERE auth_identity_id = ? AND deleted_at IS NULL", Integer.class,
        authIdentityId);
    return count == null ? 0 : count;
  }
}
