package com.mnd.iam.common.exception;

import com.mnd.iam.common.api.ApiErrorCode;
import org.springframework.http.HttpStatus;

/** {@code 401}: the caller could not be authenticated (for example a wrong second-factor code). */
public class UnauthorizedException extends ApiException {

  public UnauthorizedException(String message) {
    super(HttpStatus.UNAUTHORIZED, ApiErrorCode.VALIDATION_ERROR, message);
  }
}
