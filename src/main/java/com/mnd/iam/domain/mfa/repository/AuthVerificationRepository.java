package com.mnd.iam.domain.mfa.repository;

import com.mnd.iam.domain.mfa.model.AuthVerification;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface AuthVerificationRepository extends JpaRepository<AuthVerification, String> {

  /** The verified, active account phones of an identity (entity type {@code phone}); at most one by the V003 unique index. */
  @Query("select verification.entityId from AuthVerification verification where verification.authIdentityId = :identityId "
      + "and verification.entityType = 'phone' and verification.verifiedAt is not null and verification.deletedAt is null")
  List<String> findVerifiedAccountPhones(@Param("identityId") String identityId);
}
