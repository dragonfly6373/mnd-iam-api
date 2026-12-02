package com.mnd.iam.domain.mfa.repository;

import com.mnd.iam.common.persistence.SoftDeleteRepository;
import com.mnd.iam.domain.mfa.dto.OtpPurpose;
import com.mnd.iam.domain.mfa.model.AuthOtpChallenge;
import jakarta.persistence.LockModeType;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/** Challenges; the queries are store-api's {@code AuthOtpChallengeRepository} (E04-T02). */
public interface AuthOtpChallengeRepository extends SoftDeleteRepository<AuthOtpChallenge, String> {

  /** Rate-limit window by phone. Counts soft-deleted rows on purpose (ADR-029 §3). */
  long countByPhoneE164AndCreatedAtAfter(String phoneE164, OffsetDateTime after);

  /** Rate-limit window by identity. Counts soft-deleted rows on purpose (ADR-029 §3). */
  long countByAuthIdentityIdAndCreatedAtAfter(String authIdentityId, OffsetDateTime after);

  boolean existsByAuthIdentityIdAndPurposeAndPhoneE164AndCreatedAtAfter(String authIdentityId, OtpPurpose purpose,
      String phoneE164, OffsetDateTime after);

  List<AuthOtpChallenge> findAllByAuthIdentityIdAndPurposeAndPhoneE164AndConsumedAtIsNullAndDeletedAtIsNull(
      String authIdentityId, OtpPurpose purpose, String phoneE164);

  /** Scalar read (no managed entity), so a following locking read sees committed state. */
  @Query("select challenge.phoneE164 from AuthOtpChallenge challenge where challenge.id = :id "
      + "and challenge.authIdentityId = :authIdentityId and challenge.purpose = :purpose and challenge.deletedAt is null")
  Optional<String> findPhone(@Param("id") String id, @Param("authIdentityId") String authIdentityId,
      @Param("purpose") OtpPurpose purpose);

  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select challenge from AuthOtpChallenge challenge where challenge.id = :id "
      + "and challenge.authIdentityId = :authIdentityId and challenge.purpose = :purpose and challenge.deletedAt is null")
  Optional<AuthOtpChallenge> findForUpdate(@Param("id") String id, @Param("authIdentityId") String authIdentityId,
      @Param("purpose") OtpPurpose purpose);
}
