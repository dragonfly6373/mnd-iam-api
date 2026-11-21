package com.mnd.iam.common.exception;

import com.mnd.iam.common.api.ApiErrorCode;
import org.springframework.http.HttpStatus;

/**
 * {@code 404}: the resource does not exist or is not visible to the caller. Uses
 * {@link ApiErrorCode#VALIDATION_ERROR}, as mnd-store-api does.
 */
public class ResourceNotFoundException extends ApiException {

  public ResourceNotFoundException(String message) {
    super(HttpStatus.NOT_FOUND, ApiErrorCode.VALIDATION_ERROR, message);
  }
}
