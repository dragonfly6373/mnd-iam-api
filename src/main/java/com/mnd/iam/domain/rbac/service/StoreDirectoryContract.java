package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.domain.rbac.dto.StoreDirectoryChange;
import com.mnd.iam.domain.rbac.dto.StoreStatus;
import java.time.OffsetDateTime;

/**
 * Applies store lifecycle changes pushed by store-api (the machine endpoint of ADR-003 D5), by
 * role provisioning (D6), and by the data copy (E07-T02).
 */
public interface StoreDirectoryContract {

  /**
   * Records {@code status} for {@code storeId} if {@code changedAt} is newer than the stored change;
   * an equal or older change is ignored ({@link StoreDirectoryChange.Outcome#STALE}).
   *
   * @throws com.mnd.iam.common.exception.BadRequestException ({@code 400}) for a blank or longer
   *     than 255-character store id, a missing status or time, or a time more than 5 minutes ahead
   *     of this server's clock (D7)
   */
  StoreDirectoryChange applyChange(String storeId, StoreStatus status, OffsetDateTime changedAt);
}
