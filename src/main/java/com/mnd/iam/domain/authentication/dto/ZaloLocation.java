package com.mnd.iam.domain.authentication.dto;

import java.math.BigDecimal;

/** Transient coordinates of a Mini App user (ADR-054 D7): never stored, cached, or logged; {@code toString} is redacted. */
public record ZaloLocation(BigDecimal latitude, BigDecimal longitude) {

  @Override
  public String toString() {
    return "ZaloLocation[redacted]";
  }
}
