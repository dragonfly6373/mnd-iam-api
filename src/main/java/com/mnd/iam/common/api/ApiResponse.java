package com.mnd.iam.common.api;

import java.util.List;

/**
 * The response envelope: {@code {"data": ..., "meta": ..., "errors": [...]}}. Same shape as
 * mnd-store-api, so clients that parse store-api responses parse these too.
 */
public record ApiResponse<T>(T data, PaginationMetadata meta, List<ApiError> errors) {

  public ApiResponse {
    errors = errors == null ? List.of() : List.copyOf(errors);
  }

  public static <T> ApiResponse<T> success(T data) {
    return new ApiResponse<>(data, null, List.of());
  }

  public static <T> ApiResponse<T> paginated(T data, PaginationMetadata metadata) {
    return new ApiResponse<>(data, metadata, List.of());
  }

  public static ApiResponse<Void> failure(List<ApiError> errors) {
    return new ApiResponse<>(null, null, errors);
  }
}
