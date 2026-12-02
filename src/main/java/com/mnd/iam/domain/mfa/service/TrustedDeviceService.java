package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.mfa.repository.TrustedDeviceRepository;
import org.slf4j.Logger;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * {@link TrustedDeviceContract}. Logging: {@code NOTICE} on {@code audit.mfa.trusted_device} when devices are revoked
 * (identity id, reason, count); device tokens are never logged.
 */
@Service
class TrustedDeviceService implements TrustedDeviceContract {

  private static final Logger audit = AuditLoggers.get("mfa", "trusted_device");

  private final TrustedDeviceRepository devices;

  TrustedDeviceService(TrustedDeviceRepository devices) {
    this.devices = devices;
  }

  @Override
  @Transactional
  public int revokeAll(String authIdentityId, String reason) {
    int revoked = devices.revokeAll(authIdentityId);
    if (revoked > 0) {
      audit.info("trustedDevice.revokedAll identity={} reason={} count={}", LogSafe.id(authIdentityId), reason, revoked);
    }
    return revoked;
  }
}
