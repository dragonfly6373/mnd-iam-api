package com.mnd.iam.common.api;

/**
 * Error codes of the envelope: mnd-store-api's set, so clients parse both services alike (a
 * {@code 404} carries {@code VALIDATION_ERROR} there too), plus
 * {@code UNAUTHORIZED} and {@code FORBIDDEN} are this service's additions (E06-T02, source issue #8): store-api answers both with
 * {@code VALIDATION_ERROR}, which a client cannot tell apart from a bad request.
 */
public enum ApiErrorCode {
  VALIDATION_ERROR,
  /** {@code 401}: no valid credential (E06-T02, store-api SAD §14 issue #8). */
  UNAUTHORIZED,
  /** {@code 403}: authenticated but not allowed; {@link #STEP_UP_REQUIRED} stays the code of a missing step-up proof. */
  FORBIDDEN,
  DOMAIN_CONFLICT,
  STEP_UP_REQUIRED,
  SERVICE_UNAVAILABLE,
  INTERNAL_ERROR
}
