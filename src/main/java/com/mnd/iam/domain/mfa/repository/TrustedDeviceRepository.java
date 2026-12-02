package com.mnd.iam.domain.mfa.repository;

import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.stereotype.Repository;

/** SQL for trusted devices in V004 {@code auth_trusted_device}. Only a SHA-256 hash of a device token is stored. */
@Repository
public class TrustedDeviceRepository {

  private final JdbcOperations jdbc;

  TrustedDeviceRepository(JdbcOperations jdbc) {
    this.jdbc = jdbc;
  }

  /** Revokes every active device of the identity; returns how many. */
  public int revokeAll(String identityId) {
    return jdbc.update("UPDATE auth_trusted_device SET revoked_at = now(), updated_at = now() WHERE auth_identity_id = ? "
        + "AND revoked_at IS NULL AND deleted_at IS NULL", identityId);
  }
}
