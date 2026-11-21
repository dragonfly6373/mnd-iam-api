package com.mnd.iam.domain.identity.repository;

import com.mnd.iam.common.persistence.SoftDeleteRepository;
import com.mnd.iam.domain.identity.model.AuthIdentity;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface AuthIdentityRepository extends SoftDeleteRepository<AuthIdentity, String> {

  boolean existsByIdAndDeletedAtIsNull(String id);

  /** For state-changing flows only (MFA, verification, invitations); never on the request hot path. */
  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select identity from AuthIdentity identity where identity.id = :id and identity.deletedAt is null")
  Optional<AuthIdentity> findByIdAndDeletedAtIsNullForUpdate(@Param("id") String id);
}
