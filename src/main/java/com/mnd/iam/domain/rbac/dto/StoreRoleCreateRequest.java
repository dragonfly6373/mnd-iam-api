package com.mnd.iam.domain.rbac.dto;

import java.util.List;

/**
 * A new store role (store-api {@code StoreRoleCreateRequest}). {@code code} matches
 * {@code [a-z0-9][a-z0-9._-]{0,63}}; {@code name} is 1 to 255 characters; {@code description} at
 * most 1000; {@code permissions} are catalog codes. The role service checks these rules (E02-T01).
 */
public record StoreRoleCreateRequest(String code, String name, String description, List<String> permissions) {}
