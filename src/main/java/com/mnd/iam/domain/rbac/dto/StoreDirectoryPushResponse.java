package com.mnd.iam.domain.rbac.dto;

import com.mnd.iam.domain.rbac.dto.StoreDirectoryChange.Outcome;
import java.time.OffsetDateTime;

/**
 * Answer of the store push: the fields of {@link StoreDirectoryChange} plus {@code ownership}, which is
 * {@code null} unless the push named an owner for an active store.
 */
public record StoreDirectoryPushResponse(
    String storeId, StoreStatus status, OffsetDateTime sourceChangedAt, Outcome outcome,
    StoreRoleProvisioningResult ownership) {

  public static StoreDirectoryPushResponse of(StoreDirectoryChange change, StoreRoleProvisioningResult ownership) {
    return new StoreDirectoryPushResponse(change.storeId(), change.status(), change.sourceChangedAt(),
        change.outcome(), ownership);
  }
}
