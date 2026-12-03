package com.mnd.iam.common.exception;

import com.mnd.iam.common.api.ApiErrorCode;
import org.springframework.http.HttpStatus;

/**
 * {@code 403}: the caller is authenticated but not allowed to perform the action. Uses
 * {@link ApiErrorCode#FORBIDDEN} (store-api sends {@code VALIDATION_ERROR}; E06-T02).
 */
public class ForbiddenException extends ApiException {

  public ForbiddenException(String message) {
    super(HttpStatus.FORBIDDEN, ApiErrorCode.FORBIDDEN, message);
  }

  /** A {@code 403} with a specific envelope code, for example {@code STEP_UP_REQUIRED} (store-api ADR-029). */
  public ForbiddenException(ApiErrorCode code, String message) {
    super(HttpStatus.FORBIDDEN, code, message);
  }
}
