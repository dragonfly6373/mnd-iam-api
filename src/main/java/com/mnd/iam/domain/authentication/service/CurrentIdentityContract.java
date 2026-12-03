package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.domain.authentication.dto.CurrentIdentityView;

/** The caller's own identity, MFA state, and permissions for {@code GET /iam/me} (E03-T08, E02-T03 OD1). */
public interface CurrentIdentityContract {

  /**
   * Profile, MFA, and permissions of the identity. Permissions come from the same resolution as the token claims
   * and the services' checks. {@code phoneVerified} is {@code false} until E04-T03 (confirmed by user decision 2026-12-03).
   */
  CurrentIdentityView describe(String authIdentityId);
}
