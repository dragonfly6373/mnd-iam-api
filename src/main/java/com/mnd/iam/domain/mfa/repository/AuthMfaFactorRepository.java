package com.mnd.iam.domain.mfa.repository;

import com.mnd.iam.common.persistence.SoftDeleteRepository;
import com.mnd.iam.domain.mfa.model.AuthMfaFactor;

/** MFA factors (E02-T02 reads only; E04 adds the lifecycle). */
public interface AuthMfaFactorRepository extends SoftDeleteRepository<AuthMfaFactor, String> {

  boolean existsByAuthIdentityIdAndStatusAndDeletedAtIsNull(String authIdentityId, String status);
}
