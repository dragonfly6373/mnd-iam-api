package com.mnd.iam.domain.identity.repository;

import com.mnd.iam.common.persistence.SoftDeleteRepository;
import com.mnd.iam.domain.identity.model.AccountHolder;
import java.util.Optional;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface AccountHolderRepository extends SoftDeleteRepository<AccountHolder, String> {

  Optional<AccountHolder> findByProviderIdAndExternalIdAndDeletedAtIsNull(String providerId, String externalId);

  /**
   * Inserts a live holder for the key unless one exists (the partial unique index decides, so a
   * race neither fails nor aborts the transaction). Returns 1 when this call created it.
   */
  @Modifying
  @Query(value = "INSERT INTO account_holder (id, provider_id, external_id) VALUES (:id, :provider, :external) "
      + "ON CONFLICT (provider_id, external_id) WHERE deleted_at IS NULL DO NOTHING", nativeQuery = true)
  int insertIfAbsent(@Param("id") String id, @Param("provider") String provider, @Param("external") String external);
}
