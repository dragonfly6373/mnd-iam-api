package com.mnd.iam.common.api;

import com.fasterxml.jackson.annotation.JsonInclude;

/** Pagination block of the envelope's {@code meta} field (store-api shape). */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record PaginationMetadata(long total, int page, int limit, String cursor) {

  public PaginationMetadata {
    if (total < 0 || page < 0 || limit < 1) {
      throw new IllegalArgumentException("Pagination values are out of range");
    }
  }
}
