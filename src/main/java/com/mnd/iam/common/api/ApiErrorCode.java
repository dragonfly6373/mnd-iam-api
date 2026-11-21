package com.mnd.iam.common.api;

/**
 * Error codes of the envelope: mnd-store-api's set, so clients parse both services alike (a
 * {@code 404} carries {@code VALIDATION_ERROR} there too). E06-T02 decides any new code, such as
 * distinct codes for {@code 401} and {@code 403} (source issue #8).
 */
public enum ApiErrorCode {
  VALIDATION_ERROR,
  DOMAIN_CONFLICT,
  STEP_UP_REQUIRED,
  SERVICE_UNAVAILABLE,
  INTERNAL_ERROR
}
