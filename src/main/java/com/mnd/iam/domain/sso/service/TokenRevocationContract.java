package com.mnd.iam.domain.sso.service;

import com.mnd.iam.domain.sso.dto.RevocationReason;
import com.mnd.iam.domain.sso.dto.RevocationResult;
import java.time.Instant;

/**
 * Revocation of what this service issued (E03-T07, plan P3 and R3). Refresh tokens and authorizations are deleted at
 * once. An access token that was already issued stays valid at a downstream service that verifies the JWT alone, until
 * it expires (at most 5 minutes, plan R3); this service's own resource server and UserInfo refuse it through the
 * per-identity cutoff ({@link #isAccessTokenRevoked}).
 */
public interface TokenRevocationContract {

  /**
   * Revokes every authorization and sign-in session of the identity and raises its access-token cutoff to now. Callers:
   * credential, MFA, or account-phone change, deactivation, an operator. Idempotent.
   */
  RevocationResult revokeAllForIdentity(String authIdentityId, RevocationReason reason);

  /**
   * Revokes the identity's authorizations granted to one client ({@code client_id}): the effect of RP-initiated logout
   * from that client (plan P3). Other clients' tokens and the access-token cutoff are untouched. Returns how many.
   */
  int revokeClientAuthorizations(String authIdentityId, String clientId, RevocationReason reason);

  /** Whether an access token of the identity issued at {@code issuedAt} is refused by the cutoff. */
  boolean isAccessTokenRevoked(String authIdentityId, Instant issuedAt);
}
