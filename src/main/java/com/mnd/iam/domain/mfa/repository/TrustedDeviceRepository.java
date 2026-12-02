package com.mnd.iam.domain.mfa.repository;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.stereotype.Repository;

/** SQL for trusted devices in V004 {@code auth_trusted_device}. Only a SHA-256 hash of a device token is stored. */
@Repository
public class TrustedDeviceRepository {

  /** A device row without its hash. */
  public record Row(String id, String identityId, String label, String userAgent, String verifiedBy,
      OffsetDateTime lastSeenAt, OffsetDateTime trustedUntil, OffsetDateTime revokedAt, OffsetDateTime createdAt) {}

  private static final String COLUMNS = "id, auth_identity_id, label, user_agent, verified_by, last_seen_at, trusted_until, "
      + "revoked_at, created_at";

  private final JdbcOperations jdbc;

  TrustedDeviceRepository(JdbcOperations jdbc) {
    this.jdbc = jdbc;
  }

  private static Row map(java.sql.ResultSet rs, int i) throws java.sql.SQLException {
    return new Row(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5),
        rs.getObject(6, OffsetDateTime.class), rs.getObject(7, OffsetDateTime.class), rs.getObject(8, OffsetDateTime.class),
        rs.getObject(9, OffsetDateTime.class));
  }

  public Optional<Row> findByHash(String tokenHash) {
    return jdbc.query("SELECT " + COLUMNS + " FROM auth_trusted_device WHERE device_token_hash = ? AND deleted_at IS NULL",
        TrustedDeviceRepository::map, tokenHash).stream().findFirst();
  }

  public void touch(String id, OffsetDateTime lastSeenAt, OffsetDateTime trustedUntil) {
    jdbc.update("UPDATE auth_trusted_device SET last_seen_at = ?, trusted_until = ?, updated_at = now() WHERE id = ?",
        lastSeenAt, trustedUntil, id);
  }

  public void insert(String id, String identityId, String tokenHash, String label, String userAgent, String verifiedBy,
      OffsetDateTime now, OffsetDateTime trustedUntil) {
    jdbc.update("INSERT INTO auth_trusted_device (id, auth_identity_id, device_token_hash, label, user_agent, verified_by, "
        + "last_seen_at, trusted_until) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", id, identityId, tokenHash, label, userAgent,
        verifiedBy, now, trustedUntil);
  }

  /** Revokes the oldest-seen active devices beyond {@code keep}; returns how many. */
  public int revokeBeyond(String identityId, int keep) {
    return jdbc.update("UPDATE auth_trusted_device SET revoked_at = now(), updated_at = now() WHERE id IN ("
        + "SELECT id FROM auth_trusted_device WHERE auth_identity_id = ? AND revoked_at IS NULL AND deleted_at IS NULL "
        + "ORDER BY last_seen_at DESC, created_at DESC OFFSET ?)", identityId, keep);
  }

  public List<Row> listActive(String identityId, OffsetDateTime now) {
    return jdbc.query("SELECT " + COLUMNS + " FROM auth_trusted_device WHERE auth_identity_id = ? AND revoked_at IS NULL "
        + "AND deleted_at IS NULL AND trusted_until > ? ORDER BY last_seen_at DESC", TrustedDeviceRepository::map,
        identityId, now);
  }

  /** Revokes one active device of the identity; returns 0 when it is not the identity's or already revoked. */
  public int revoke(String identityId, String id) {
    return jdbc.update("UPDATE auth_trusted_device SET revoked_at = now(), updated_at = now() WHERE id = ? "
        + "AND auth_identity_id = ? AND revoked_at IS NULL AND deleted_at IS NULL", id, identityId);
  }

  /** Revokes every active device of the identity; returns how many. */
  public int revokeAll(String identityId) {
    return jdbc.update("UPDATE auth_trusted_device SET revoked_at = now(), updated_at = now() WHERE auth_identity_id = ? "
        + "AND revoked_at IS NULL AND deleted_at IS NULL", identityId);
  }
}
