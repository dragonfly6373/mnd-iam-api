package com.mnd.iam.domain.rbac.repository;

import java.time.OffsetDateTime;
import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * {@code store_directory} through plain SQL: the ordered upsert (ADR-003 D3) needs
 * {@code ON CONFLICT … WHERE} and {@code RETURNING}, which JPA cannot express.
 */
@Repository
public class StoreDirectoryRepository {

  /** One row after an upsert attempt; empty when the change was stale. */
  public record UpsertResult(String status, OffsetDateTime sourceChangedAt, String previousStatus, boolean inserted) {}

  public record Row(String status, OffsetDateTime sourceChangedAt) {}

  private final JdbcClient jdbc;

  public StoreDirectoryRepository(JdbcClient jdbc) {
    this.jdbc = jdbc;
  }

  public Optional<String> findStatus(String storeId) {
    return jdbc.sql("SELECT status FROM store_directory WHERE store_id = :storeId")
        .param("storeId", storeId)
        .query(String.class)
        .optional();
  }

  /**
   * The store's status, with its row locked until the transaction ends ({@code FOR UPDATE}). Role
   * provisioning takes this lock, so provisionings of one store run one at a time (E02-T01).
   */
  public Optional<String> lockStatus(String storeId) {
    return jdbc.sql("SELECT status FROM store_directory WHERE store_id = :storeId FOR UPDATE")
        .param("storeId", storeId)
        .query(String.class)
        .optional();
  }

  public Optional<Row> find(String storeId) {
    return jdbc.sql("SELECT status, source_changed_at FROM store_directory WHERE store_id = :storeId")
        .param("storeId", storeId)
        .query((rs, i) -> new Row(rs.getString(1), rs.getObject(2, OffsetDateTime.class)))
        .optional();
  }

  /**
   * Inserts the store, or updates it only if {@code changedAt} is newer than the stored change.
   * Concurrent first inserts are serialized by the primary key; the loser re-checks the newer-than
   * condition against the winner's row. Empty when the change was not newer.
   */
  public Optional<UpsertResult> upsertIfNewer(String storeId, String status, OffsetDateTime changedAt) {
    return jdbc.sql("""
            WITH previous AS (SELECT status FROM store_directory WHERE store_id = :storeId)
            INSERT INTO store_directory (store_id, status, source_changed_at, created_at, updated_at)
            VALUES (:storeId, :status, :changedAt, now(), now())
            ON CONFLICT (store_id) DO UPDATE
                SET status = EXCLUDED.status,
                    source_changed_at = EXCLUDED.source_changed_at,
                    updated_at = now()
                WHERE store_directory.source_changed_at < EXCLUDED.source_changed_at
            RETURNING store_directory.status, store_directory.source_changed_at,
                (SELECT status FROM previous) AS previous_status, (xmax = 0) AS inserted
            """)
        .param("storeId", storeId)
        .param("status", status)
        .param("changedAt", changedAt)
        .query((rs, i) -> new UpsertResult(rs.getString(1), rs.getObject(2, OffsetDateTime.class),
            rs.getString(3), rs.getBoolean(4)))
        .optional();
  }
}
