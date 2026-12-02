package com.mnd.iam.domain.rbac.dto;

import java.time.OffsetDateTime;

/** Body of {@code PUT /system/store-directory/{storeId}} (ADR-003 D5): {@code status} is {@code active} or {@code deactivated}. */
public record StoreDirectoryPushRequest(String status, OffsetDateTime changedAt) {}
