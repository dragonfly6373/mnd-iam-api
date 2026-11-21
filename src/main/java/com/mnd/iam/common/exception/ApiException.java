package com.mnd.iam.common.exception;

import com.mnd.iam.common.api.ApiErrorCode;
import org.springframework.http.HttpStatus;

/**
 * Base type for errors that map to an HTTP status and {@link ApiErrorCode}. Throw a status
 * subclass such as {@link BadRequestException} instead of extending this class elsewhere.
 *
 * <p>The message is returned to the client: never put a secret, token, or personal data in it.
 */
public abstract class ApiException extends RuntimeException {

  private final HttpStatus status;
  private final ApiErrorCode code;

  protected ApiException(HttpStatus status, ApiErrorCode code, String message) {
    super(message);
    this.status = status;
    this.code = code;
  }

  public HttpStatus getStatus() {
    return status;
  }

  public ApiErrorCode getCode() {
    return code;
  }
}
