package com.mnd.iam.common.exception;

import com.mnd.iam.common.api.ApiError;
import com.mnd.iam.common.api.ApiErrorCode;
import com.mnd.iam.common.api.ApiResponse;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.resource.NoResourceFoundException;

/**
 * Maps exceptions to the envelope and logs each outcome (CONTEXT §1):
 *
 * <ul>
 *   <li>client rejections ({@code 4xx}) at {@code INFO};
 *   <li>server-side {@link ApiException}s ({@code 5xx}, such as a dependency being down) at
 *       {@code WARNING};
 *   <li>unhandled exceptions at {@code ERROR}, with the exception attached; the client gets a
 *       generic message.
 * </ul>
 *
 * <p>Log lines carry status and codes only, never submitted values or exception messages that
 * could contain them. Security rejections ({@code 401}/{@code 403}) are logged by the security
 * layer at {@code WARNING} (E03-T08).
 */
@RestControllerAdvice
public class ApiExceptionHandler {

  private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);

  static final String INTERNAL_ERROR_MESSAGE = "An unexpected error occurred";

  @ExceptionHandler(ApiException.class)
  public ResponseEntity<ApiResponse<Void>> handleApiException(ApiException exception) {
    HttpStatus status = exception.getStatus();
    if (status.is5xxServerError()) {
      log.warn("api.request.failed status={} code={}", status.value(), exception.getCode());
    } else {
      log.info("api.request.rejected status={} code={}", status.value(), exception.getCode());
    }
    return respond(status, exception.getCode(), exception.getMessage());
  }

  @ExceptionHandler(HttpMessageNotReadableException.class)
  public ResponseEntity<ApiResponse<Void>> handleUnreadable(HttpMessageNotReadableException ex) {
    log.info("api.request.rejected status=400 code={} reason=unreadableBody",
        ApiErrorCode.VALIDATION_ERROR);
    return respond(HttpStatus.BAD_REQUEST, ApiErrorCode.VALIDATION_ERROR,
        "Request body is missing or malformed");
  }

  @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
  public ResponseEntity<ApiResponse<Void>> handleMethod(HttpRequestMethodNotSupportedException ex) {
    log.info("api.request.rejected status=405 code={} reason=methodNotAllowed",
        ApiErrorCode.VALIDATION_ERROR);
    return respond(HttpStatus.METHOD_NOT_ALLOWED, ApiErrorCode.VALIDATION_ERROR,
        "Method not allowed");
  }

  @ExceptionHandler(NoResourceFoundException.class)
  public ResponseEntity<ApiResponse<Void>> handleNoResource(NoResourceFoundException ex) {
    log.info("api.request.rejected status=404 code={} reason=noRoute",
        ApiErrorCode.VALIDATION_ERROR);
    return respond(HttpStatus.NOT_FOUND, ApiErrorCode.VALIDATION_ERROR, "Not found");
  }

  @ExceptionHandler(Exception.class)
  public ResponseEntity<ApiResponse<Void>> handleUnexpected(Exception exception) {
    log.error("api.request.error status=500 code={} type={}",
        ApiErrorCode.INTERNAL_ERROR, exception.getClass().getName(), exception);
    return respond(HttpStatus.INTERNAL_SERVER_ERROR, ApiErrorCode.INTERNAL_ERROR,
        INTERNAL_ERROR_MESSAGE);
  }

  private static ResponseEntity<ApiResponse<Void>> respond(
      HttpStatus status, ApiErrorCode code, String message) {
    return ResponseEntity.status(status)
        .body(ApiResponse.failure(List.of(new ApiError(code, message))));
  }
}
