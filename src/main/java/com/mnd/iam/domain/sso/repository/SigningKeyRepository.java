package com.mnd.iam.domain.sso.repository;

import com.mnd.iam.domain.sso.dto.SigningKeyState;
import com.mnd.iam.domain.sso.model.SigningKey;
import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/** Signing keys (V009, E03-T02). */
public interface SigningKeyRepository extends JpaRepository<SigningKey, String> {

  Optional<SigningKey> findByState(SigningKeyState state);

  List<SigningKey> findAllByStateInOrderByCreatedAtDesc(Collection<SigningKeyState> states);

  List<SigningKey> findAllByStateAndExpiresAtLessThanEqual(SigningKeyState state, Instant now);

  /**
   * The active key, locked until the transaction ends, or empty when another transaction holds it
   * ({@code FOR UPDATE SKIP LOCKED}, ADR-001 D17): one instance runs maintenance at a time (OD3-A).
   */
  @Query(value = "SELECT * FROM signing_key WHERE state = 'active' FOR UPDATE SKIP LOCKED", nativeQuery = true)
  Optional<SigningKey> claimActive();

  /** The key, locked until the transaction ends (operator operations wait rather than skip). */
  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select k from SigningKey k where k.kid = :kid")
  Optional<SigningKey> lockByKid(@Param("kid") String kid);
}
