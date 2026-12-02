package com.mnd.iam.common.exception;

import com.mnd.iam.common.api.ApiErrorCode;
import org.springframework.http.HttpStatus;

/** {@code 429}: the caller exceeded a rate or attempt limit (store-api's class; its code is {@code DOMAIN_CONFLICT}). */
public class TooManyRequestsException extends ApiException {

  public TooManyRequestsException(String message) {
    super(HttpStatus.TOO_MANY_REQUESTS, ApiErrorCode.DOMAIN_CONFLICT, message);
  }
}
