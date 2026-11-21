package com.mnd.iam.domain.identity.repository;

import com.mnd.iam.common.persistence.SoftDeleteRepository;
import com.mnd.iam.domain.identity.model.ProviderIdentity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;

public interface ProviderIdentityRepository extends SoftDeleteRepository<ProviderIdentity, String> {

  /** The active binding whose auth identity is active too (sign-in resolution). */
  @EntityGraph(attributePaths = "authIdentity")
  Optional<ProviderIdentity> findByProviderAndEntityIdAndDeletedAtIsNullAndAuthIdentity_DeletedAtIsNull(
      String provider, String entityId);

  /** The one row for a subject, soft-deleted or not: the unique index is not partial. */
  @EntityGraph(attributePaths = "authIdentity")
  Optional<ProviderIdentity> findByProviderAndEntityId(String provider, String entityId);

  List<ProviderIdentity> findAllByAuthIdentity_IdAndDeletedAtIsNull(String authIdentityId);
}
