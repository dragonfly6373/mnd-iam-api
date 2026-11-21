package com.mnd.iam.common.exception;

import com.mnd.iam.common.api.ApiErrorCode;
import org.springframework.http.HttpStatus;

/** {@code 409}: the request conflicts with the current state. */
public class ConflictException extends ApiException {

  public ConflictException(String message) {
    super(HttpStatus.CONFLICT, ApiErrorCode.DOMAIN_CONFLICT, message);
  }
}
