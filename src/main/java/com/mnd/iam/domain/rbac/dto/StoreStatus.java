package com.mnd.iam.domain.rbac.dto;

import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;

/** Lifecycle status of a store in the store directory (ADR-003 D2). */
public enum StoreStatus {
  ACTIVE("active"),
  DEACTIVATED("deactivated");

  private final String code;

  StoreStatus(String code) {
    this.code = code;
  }

  /** The stored and wire value. */
  public String code() {
    return code;
  }

  public static Optional<StoreStatus> fromCode(String code) {
    if (code == null) {
      return Optional.empty();
    }
    String normalized = code.trim().toLowerCase(Locale.ROOT);
    return Arrays.stream(values()).filter(status -> status.code.equals(normalized)).findFirst();
  }
}
