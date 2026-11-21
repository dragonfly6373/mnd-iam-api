package com.mnd.iam.common.logging;

import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Security and grant events go to {@code audit.<domain>.<topic>} loggers (CONTEXT §1). An event on
 * an audit logger without a severity marker is {@code NOTICE} at {@code info}, so production
 * keeps it.
 *
 * <pre>{@code
 * private static final Logger audit = AuditLoggers.get("rbac", "role");
 * audit.info("rbac.role.granted role={} store={}", roleId, storeId);
 * }</pre>
 */
public final class AuditLoggers {

  public static final String PREFIX = "audit";

  private static final Pattern SEGMENT = Pattern.compile("[a-z][a-z0-9_]*");

  private AuditLoggers() {}

  /**
   * The audit logger {@code audit.<domain>.<topic>}.
   *
   * @throws IllegalArgumentException when a segment is not lower-case letters, digits, or {@code _}
   */
  public static Logger get(String domain, String topic) {
    return LoggerFactory.getLogger(name(domain, topic));
  }

  static String name(String domain, String topic) {
    requireSegment("domain", domain);
    requireSegment("topic", topic);
    return PREFIX + "." + domain + "." + topic;
  }

  /** Whether events of {@code loggerName} are audit events: {@code audit} or {@code audit.*}. */
  public static boolean isAudit(String loggerName) {
    return loggerName != null
        && (loggerName.equals(PREFIX) || loggerName.startsWith(PREFIX + "."));
  }

  private static void requireSegment(String label, String value) {
    if (value == null || !SEGMENT.matcher(value).matches()) {
      throw new IllegalArgumentException("invalid audit logger " + label + " '" + value + "'");
    }
  }
}
