package com.mnd.iam.common.exception;

import com.mnd.iam.common.api.ApiErrorCode;
import org.springframework.http.HttpStatus;

/** {@code 410}: the resource existed but is no longer available (an expired enrollment, a consumed invitation). */
public class GoneException extends ApiException {

  public GoneException(String message) {
    super(HttpStatus.GONE, ApiErrorCode.VALIDATION_ERROR, message);
  }
}
