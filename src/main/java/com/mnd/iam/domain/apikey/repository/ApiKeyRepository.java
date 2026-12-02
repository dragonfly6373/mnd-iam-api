package com.mnd.iam.domain.apikey.repository;

import com.mnd.iam.domain.apikey.model.ApiKey;
import jakarta.persistence.LockModeType;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface ApiKeyRepository extends JpaRepository<ApiKey, String> {

  Optional<ApiKey> findByIdAndDeletedAtIsNull(String id);

  /** The creator's keys, revoked ones included, newest first. */
  List<ApiKey> findByCreatedByAndDeletedAtIsNullOrderByCreatedAtDesc(String createdBy);

  /** A creator's key, locked, so concurrent revocations keep one set of revocation metadata. */
  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select key from ApiKey key where key.id = :id and key.createdBy = :creator and key.deletedAt is null")
  Optional<ApiKey> findOwnedForUpdate(@Param("id") String id, @Param("creator") String creator);

  /**
   * Writes {@code last_used_at} at most once per 60 seconds: a row that another request is already updating is
   * skipped, so the hot path never waits for it.
   */
  @Modifying
  @Query(value = "UPDATE api_key SET last_used_at = now() WHERE id IN (SELECT id FROM api_key WHERE id = :id AND "
      + "(last_used_at IS NULL OR last_used_at < now() - interval '60 seconds') FOR UPDATE SKIP LOCKED)", nativeQuery = true)
  int touchLastUsed(@Param("id") String id);
}
