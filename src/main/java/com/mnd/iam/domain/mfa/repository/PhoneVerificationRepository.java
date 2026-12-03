package com.mnd.iam.domain.mfa.repository;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.stereotype.Repository;

/** SQL for verified phones in the baseline table {@code auth_verification} (V001, V003 unique index). */
@Repository
public class PhoneVerificationRepository {

  /** An active verified row. */
  public record Row(String id, String phone, String entityType, OffsetDateTime verifiedAt) {}

  private final JdbcOperations jdbc;

  PhoneVerificationRepository(JdbcOperations jdbc) {
    this.jdbc = jdbc;
  }

  /** Serializes work on one phone number across identities until the transaction ends. */
  public void lockPhone(String phoneE164) {
    jdbc.queryForObject("SELECT pg_advisory_xact_lock(hashtext(?))", Object.class, "phone-verification:" + phoneE164);
  }

  public Optional<Row> findVerified(String identityId, String phone, String entityType) {
    return jdbc.query("SELECT id, entity_id, entity_type, verified_at FROM auth_verification WHERE auth_identity_id = ? "
        + "AND entity_id = ? AND entity_type = ? AND verified_at IS NOT NULL AND deleted_at IS NULL", (rs, i) ->
            new Row(rs.getString(1), rs.getString(2), rs.getString(3), rs.getObject(4, OffsetDateTime.class)),
        identityId, phone, entityType).stream().findFirst();
  }

  /** The verified account phones of the identity (at most one by the V003 index). */
  public List<String> accountPhones(String identityId) {
    return jdbc.queryForList("SELECT entity_id FROM auth_verification WHERE auth_identity_id = ? AND entity_type = 'phone' "
        + "AND verified_at IS NOT NULL AND deleted_at IS NULL", String.class, identityId);
  }

  /** Whether another identity holds the phone as its verified, active account phone. */
  public boolean accountPhoneOwnedByOther(String phone, String identityId) {
    Integer count = jdbc.queryForObject("SELECT count(*) FROM auth_verification WHERE entity_id = ? AND entity_type = 'phone' "
        + "AND verified_at IS NOT NULL AND deleted_at IS NULL AND auth_identity_id <> ?", Integer.class, phone, identityId);
    return count != null && count > 0;
  }

  public void softDeleteAccountPhones(String identityId) {
    jdbc.update("UPDATE auth_verification SET deleted_at = now(), updated_at = now() WHERE auth_identity_id = ? "
        + "AND entity_type = 'phone' AND deleted_at IS NULL", identityId);
  }

  public void insertVerified(String id, String identityId, String phone, String entityType) {
    jdbc.update("INSERT INTO auth_verification (id, auth_identity_id, entity_id, entity_type, code_provider, verified_at, "
        + "requested_at) VALUES (?, ?, ?, ?, 'zalo_zns', now(), now())", id, identityId, phone, entityType);
  }

  public void insertVerified(String id, String identityId, String phone, String entityType, String codeProvider) {
    jdbc.update("INSERT INTO auth_verification (id, auth_identity_id, entity_id, entity_type, code_provider, verified_at, "
        + "requested_at) VALUES (?, ?, ?, ?, ?, now(), now())", id, identityId, phone, entityType, codeProvider);
  }

  /** The active identity (other than {@code exceptIdentityId}) holding the phone as its verified account phone. */
  public Optional<String> accountPhoneHolder(String phone, String exceptIdentityId) {
    return jdbc.queryForList("SELECT v.auth_identity_id FROM auth_verification v JOIN auth_identity i ON i.id = v.auth_identity_id "
        + "AND i.deleted_at IS NULL WHERE v.entity_id = ? AND v.entity_type = 'phone' AND v.verified_at IS NOT NULL "
        + "AND v.deleted_at IS NULL AND v.auth_identity_id <> ?", String.class, phone, exceptIdentityId).stream().findFirst();
  }

  /** Re-verifies an existing active contact phone: refreshes its time and marks it verified. */
  public int refreshVerified(String identityId, String phone, String entityType) {
    return jdbc.update("UPDATE auth_verification SET verified_at = now(), updated_at = now() WHERE auth_identity_id = ? "
        + "AND entity_id = ? AND entity_type = ? AND deleted_at IS NULL", identityId, phone, entityType);
  }
}
