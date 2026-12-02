package com.mnd.iam.domain.rbac.dto;

import java.util.List;

/**
 * A platform role with its permission codes and the ids of its active holders (store-api ADR-036 D9):
 * ids only, never names or emails.
 */
public record PlatformRoleView(String id, String code, String name, String description,
    List<String> permissions, List<String> holderUserIds) {
}
