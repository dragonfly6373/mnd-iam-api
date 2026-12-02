package com.mnd.iam.domain.mfa.repository;

import com.mnd.iam.domain.mfa.model.AuthStepUpProof;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface AuthStepUpProofRepository extends JpaRepository<AuthStepUpProof, String> {

  /** Locks the row, so concurrent consumers of one proof succeed exactly once. */
  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select proof from AuthStepUpProof proof where proof.proofHash = :hash and proof.deletedAt is null")
  Optional<AuthStepUpProof> findByProofHashForUpdate(@Param("hash") String hash);

  /** Reads the row without a lock (a pre-check that does not consume). */
  @Query("select proof from AuthStepUpProof proof where proof.proofHash = :hash and proof.deletedAt is null")
  Optional<AuthStepUpProof> findByProofHash(@Param("hash") String hash);
}
