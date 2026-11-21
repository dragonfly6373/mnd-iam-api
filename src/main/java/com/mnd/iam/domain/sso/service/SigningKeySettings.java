package com.mnd.iam.domain.sso.service;

import com.mnd.iam.common.logging.SeverityMarkers;
import java.time.Duration;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Timing of signing-key rotation (E03-T02 OD2-A), from {@code iam.sso.signing-keys.*} as ISO-8601
 * durations.
 *
 * @param rotationInterval how long a key signs before it is replaced (default {@code P90D})
 * @param publishAhead how long the next key is published before it signs (default {@code PT24H})
 * @param retiredRetention how long a retired key stays in JWKS (default {@code PT24H}); at least
 *     the 30-minute ID-token lifetime of the module plus a minute of clock skew (F35)
 * @param cacheRefresh how often an instance reloads keys changed by another instance
 * @param alertInterval the least time between two {@code ALERT} lines of the same reason
 */
public record SigningKeySettings(
    Duration rotationInterval,
    Duration publishAhead,
    Duration retiredRetention,
    Duration cacheRefresh,
    Duration alertInterval) {

  /** The module's fixed ID-token lifetime (7.2.0 {@code JwtGenerator}) plus a minute of clock skew. */
  static final Duration MIN_RETIRED_RETENTION = Duration.ofMinutes(31);
  static final Duration MIN_PUBLISH_AHEAD = Duration.ofHours(1);
  static final Duration CACHE_REFRESH = Duration.ofMinutes(1);
  static final Duration ALERT_INTERVAL = Duration.ofMinutes(1);

  private static final Logger log = LoggerFactory.getLogger(SigningKeySettings.class);

  /**
   * The verified settings.
   *
   * @throws IllegalStateException on any problem, after one {@code ERROR} line per problem and one
   *     {@code CRITICAL} {@code sso.startup.failed} line
   */
  public static SigningKeySettings verify(String rotationInterval, String publishAhead, String retiredRetention) {
    log.debug("sso.signing_keys.settings.verify.start");
    List<String> problems = new ArrayList<>();
    Duration rotation = parse("iam.sso.signing-keys.rotation-interval", rotationInterval, problems);
    Duration ahead = parse("iam.sso.signing-keys.publish-ahead", publishAhead, problems);
    Duration retention = parse("iam.sso.signing-keys.retired-retention", retiredRetention, problems);
    if (retention != null && retention.compareTo(MIN_RETIRED_RETENTION) < 0) {
      problems.add("iam.sso.signing-keys.retired-retention is " + retention + "; at least " + MIN_RETIRED_RETENTION
          + " is required (30-minute ID tokens plus clock skew)");
    }
    if (ahead != null && ahead.compareTo(MIN_PUBLISH_AHEAD) < 0) {
      problems.add("iam.sso.signing-keys.publish-ahead is " + ahead + "; at least " + MIN_PUBLISH_AHEAD
          + " is required");
    }
    if (rotation != null && ahead != null && rotation.compareTo(ahead) <= 0) {
      problems.add("iam.sso.signing-keys.rotation-interval (" + rotation
          + ") must be longer than iam.sso.signing-keys.publish-ahead (" + ahead + ")");
    }
    if (!problems.isEmpty()) {
      problems.forEach(problem -> log.error("sso.startup.problem detail=\"{}\"", problem));
      log.error(SeverityMarkers.CRITICAL,
          "sso.startup.failed problems={} reason=invalidSigningKeySettings action=fixAndRestart", problems.size());
      throw new IllegalStateException("Signing key settings are invalid: " + String.join("; ", problems));
    }
    SigningKeySettings settings = new SigningKeySettings(rotation, ahead, retention, CACHE_REFRESH, ALERT_INTERVAL);
    log.info("sso.signing_keys.settings rotationInterval={} publishAhead={} retiredRetention={}",
        rotation, ahead, retention);
    return settings;
  }

  private static Duration parse(String name, String value, List<String> problems) {
    if (value == null || value.isBlank()) {
      problems.add(name + " is not set");
      return null;
    }
    try {
      Duration duration = Duration.parse(value.strip());
      if (duration.isNegative() || duration.isZero()) {
        problems.add(name + " must be positive");
        return null;
      }
      return duration;
    } catch (DateTimeParseException e) {
      problems.add(name + " is not an ISO-8601 duration such as PT24H or P90D");
      return null;
    }
  }
}
