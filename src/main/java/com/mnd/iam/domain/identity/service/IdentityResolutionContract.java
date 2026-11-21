package com.mnd.iam.domain.identity.service;

import com.mnd.iam.domain.identity.dto.AccountHolderContext;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.dto.ProvisionedIdentity;
import com.mnd.iam.domain.identity.dto.VerifiedIdentity;
import java.util.Optional;

/** Resolves and provisions the identities behind upstream subjects (E01-T02). */
public interface IdentityResolutionContract {

  /**
   * The active provider identity for a verified upstream subject, whose auth identity is active
   * too; empty otherwise. Read-only and lock-free (request hot path). Callers turn empty into
   * {@code 401}.
   */
  Optional<VerifiedIdentity> resolveVerifiedIdentity(String provider, String entityId);

  /**
   * The active account holder with exactly this key, or empty (also for blank input). It does not
   * claim the holder belongs to the current principal (source SAD §13).
   */
  Optional<AccountHolderContext> resolveActiveAccountHolder(String providerId, String externalId);

  /**
   * Returns the active identity of a verified upstream subject, creating the auth identity and
   * provider identity when the subject is new.
   *
   * @throws com.mnd.iam.common.exception.ConflictException ({@code 409}) when the subject's
   *     identity was deactivated (never revived silently), or when the same subject is being
   *     provisioned concurrently
   * @throws IllegalArgumentException for a blank provider or entity id
   */
  ProvisionedIdentity provisionFederatedIdentity(String provider, String entityId, IdentityProvenance provenance);
}
