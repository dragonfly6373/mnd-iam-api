package com.mnd.iam.domain.rbac.dto;

import java.time.OffsetDateTime;

/**
 * Body of {@code PUT /system/store-directory/{storeId}} (ADR-003 D5): {@code status} is {@code active} or
 * {@code deactivated}. {@code ownerIdentityId} is optional (user decision 2026-12-03, Q14 = B): the IAM identity
 * id (the access token's {@code sub}) of the store's owner; with {@code active} it makes the same request
 * provision the store's default roles and grant {@code STORE_OWNER}.
 */
public record StoreDirectoryPushRequest(String status, OffsetDateTime changedAt, String ownerIdentityId) {}
