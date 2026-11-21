package com.mnd.iam.domain.rbac.dto;

import java.util.List;

/**
 * Replaces a role's name, description, and permission set; the role code cannot change
 * (store-api {@code StoreRoleUpdateRequest}). Same field rules as {@link StoreRoleCreateRequest}.
 */
public record StoreRoleUpdateRequest(String name, String description, List<String> permissions) {}
