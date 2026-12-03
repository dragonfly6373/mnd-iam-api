package com.mnd.iam.domain.identity.service;

import java.util.List;
import java.util.Optional;

/**
 * Identity-domain half of the Mini App identity link (store-api ADR-049 D4, ADR-071; E04-T07): which providers an
 * identity has, and moving the Zalo binding to the existing account. The proof of the phone and the role check belong to
 * the callers.
 */
public interface IdentityLinkContract {

  /** The provider names of the identity's active bindings; empty for an unknown or deactivated identity. */
  List<String> activeProviders(String authIdentityId);

  /** The subject (entity id) of the identity's active binding for {@code provider}, if any. */
  Optional<String> activeSubject(String authIdentityId, String provider);

  /**
   * In one transaction, under row locks on both identities: re-points the {@code zalo_mini_app} binding of {@code fromId}
   * at {@code toId} and soft-deletes {@code fromId}. The conflicts carry the reason as their message
   * ({@code notAZaloOnlyIdentity}, {@code targetUnavailable}, {@code targetHasZalo}).
   *
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) as above
   */
  void moveMiniAppBinding(String fromId, String toId);
}
