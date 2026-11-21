package com.mnd.iam.domain.rbac.dto;

/** An active assignment of a store role to a user (an auth identity id). */
public record StoreRoleGrantView(String storeId, String roleId, String userId) {}
