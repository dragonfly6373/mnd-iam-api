package com.mnd.iam.domain.sso.repository;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.stereotype.Repository;

/** Authorizations by principal and the per-identity access-token cutoff ({@code iam_token_revocation}, V012). */
@Repository
public class TokenRevocationRepository {

  private final JdbcOperations jdbc;

  TokenRevocationRepository(JdbcOperations jdbc) {
    this.jdbc = jdbc;
  }

  /** Deletes every authorization (codes, access, ID, and refresh tokens) of the principal; returns how many. */
  public int deleteAuthorizations(String principalName) {
    return jdbc.update("DELETE FROM oauth2_authorization WHERE principal_name = ?", principalName);
  }

  /** Deletes the principal's authorizations granted to one registered client (by its {@code client_id}). */
  public int deleteAuthorizations(String principalName, String clientId) {
    return jdbc.update("DELETE FROM oauth2_authorization WHERE principal_name = ? AND registered_client_id IN "
        + "(SELECT id FROM oauth2_registered_client WHERE client_id = ?)", principalName, clientId);
  }

  /** Raises the cutoff of the identity to {@code at}; it never moves back. */
  public void raiseCutoff(String authIdentityId, Instant at, String reason) {
    jdbc.update("INSERT INTO iam_token_revocation (auth_identity_id, revoked_before, reason) VALUES (?, ?, ?) "
        + "ON CONFLICT (auth_identity_id) DO UPDATE SET revoked_before = GREATEST(iam_token_revocation.revoked_before, "
        + "EXCLUDED.revoked_before), reason = EXCLUDED.reason", authIdentityId, Timestamp.from(at), reason);
  }

  public java.util.Optional<Instant> cutoff(String authIdentityId) {
    List<Timestamp> found = jdbc.query("SELECT revoked_before FROM iam_token_revocation WHERE auth_identity_id = ?",
        (rs, n) -> rs.getTimestamp(1), authIdentityId);
    return found.isEmpty() ? java.util.Optional.empty() : java.util.Optional.of(found.getFirst().toInstant());
  }
}
