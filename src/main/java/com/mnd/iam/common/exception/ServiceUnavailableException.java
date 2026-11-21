package com.mnd.iam.common.exception;

import com.mnd.iam.common.api.ApiErrorCode;
import org.springframework.http.HttpStatus;

/** {@code 503}: a dependency is unavailable; the client may retry. */
public class ServiceUnavailableException extends ApiException {

  public ServiceUnavailableException(String message) {
    super(HttpStatus.SERVICE_UNAVAILABLE, ApiErrorCode.SERVICE_UNAVAILABLE, message);
  }
}
