package com.mnd.iam.common.api;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * One entry of the envelope's {@code errors} list. {@code field} is the JSON path of a rejected
 * input (never the submitted value); it is omitted from JSON when null.
 */
public record ApiError(
    ApiErrorCode code,
    String message,
    @JsonInclude(JsonInclude.Include.NON_NULL) String field) {

  /** An error that is not tied to one input field. */
  public ApiError(ApiErrorCode code, String message) {
    this(code, message, null);
  }
}
