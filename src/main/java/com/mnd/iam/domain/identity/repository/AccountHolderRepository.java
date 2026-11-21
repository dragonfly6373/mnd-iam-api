package com.mnd.iam.domain.identity.repository;

import com.mnd.iam.common.persistence.SoftDeleteRepository;
import com.mnd.iam.domain.identity.model.AccountHolder;
import java.util.Optional;

public interface AccountHolderRepository extends SoftDeleteRepository<AccountHolder, String> {

  Optional<AccountHolder> findByProviderIdAndExternalIdAndDeletedAtIsNull(String providerId, String externalId);
}
