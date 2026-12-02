package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.domain.mfa.repository.AuthMfaFactorRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** {@link MfaStatusContract} over {@code auth_mfa_factor}; status {@code enabled} as in store-api. */
@Service
class MfaStatusService implements MfaStatusContract {

  private static final Logger log = LoggerFactory.getLogger(MfaStatusService.class);

  static final String ENABLED = "enabled";

  private final AuthMfaFactorRepository factors;

  MfaStatusService(AuthMfaFactorRepository factors) {
    this.factors = factors;
  }

  @Override
  @Transactional(readOnly = true)
  public boolean hasEnabledFactor(String authIdentityId) {
    if (authIdentityId == null || authIdentityId.isBlank()) {
      return false;
    }
    boolean enabled = factors.existsByAuthIdentityIdAndStatusAndDeletedAtIsNull(authIdentityId, ENABLED);
    log.debug("mfa.status.checked enabled={}", enabled);
    return enabled;
  }
}
