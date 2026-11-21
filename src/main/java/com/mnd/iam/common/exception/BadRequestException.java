package com.mnd.iam.common.exception;

import com.mnd.iam.common.api.ApiErrorCode;
import org.springframework.http.HttpStatus;

/** {@code 400}: the request is malformed or fails validation. */
public class BadRequestException extends ApiException {

  public BadRequestException(String message) {
    super(HttpStatus.BAD_REQUEST, ApiErrorCode.VALIDATION_ERROR, message);
  }
}
