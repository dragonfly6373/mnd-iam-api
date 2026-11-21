package com.mnd.iam.common.logging;

import java.util.List;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

/**
 * SLF4J markers for the severities that SLF4J levels cannot express. Put each on its base level:
 *
 * <pre>{@code
 * log.info(SeverityMarkers.NOTICE, "rbac.role.granted role={} store={}", roleId, storeId);
 * log.error(SeverityMarkers.CRITICAL, "rbac.grant.inconsistent identity={}", identityId);
 * log.error(SeverityMarkers.ALERT, "sso.signing_key.missing kid={}", kid);
 * }</pre>
 *
 * <p>When a marker sits on a higher level than its own severity, the higher wins.
 * {@code EMERGENCY} is reserved: any new use needs reviewer approval in its task brief.
 */
public final class SeverityMarkers {

  /** Marker names are prefixed so they cannot collide with other markers. */
  public static final String NAME_PREFIX = "SEVERITY_";

  public static final Marker DEFAULT = marker(Severity.DEFAULT);
  public static final Marker NOTICE = marker(Severity.NOTICE);
  public static final Marker CRITICAL = marker(Severity.CRITICAL);
  public static final Marker ALERT = marker(Severity.ALERT);
  public static final Marker EMERGENCY = marker(Severity.EMERGENCY);

  private static final List<Marker> ALL = List.of(DEFAULT, NOTICE, CRITICAL, ALERT, EMERGENCY);

  private SeverityMarkers() {}

  /**
   * The highest severity carried by {@code marker}, including markers it references, or
   * {@code null} when it carries none.
   */
  public static Severity severityOf(Marker marker) {
    if (marker == null) {
      return null;
    }
    Severity highest = null;
    for (Marker known : ALL) {
      if (marker.contains(known)) {
        Severity severity = Severity.valueOf(known.getName().substring(NAME_PREFIX.length()));
        highest = highest == null ? severity : Severity.max(highest, severity);
      }
    }
    return highest;
  }

  private static Marker marker(Severity severity) {
    return MarkerFactory.getMarker(NAME_PREFIX + severity.name());
  }
}
