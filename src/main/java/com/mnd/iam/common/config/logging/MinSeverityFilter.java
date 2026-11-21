package com.mnd.iam.common.config.logging;

import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.filter.Filter;
import ch.qos.logback.core.spi.FilterReply;
import com.mnd.iam.common.logging.Severity;

/**
 * Drops events below a minimum severity. Production sets {@code NOTICE} (CONTEXT §1), which a
 * Logback level cannot express because {@code NOTICE} and {@code INFO} share the {@code info}
 * level. Configured in {@code logback-spring.xml} from {@code iam.logging.min-severity}.
 */
public class MinSeverityFilter extends Filter<ILoggingEvent> {

  private Severity minSeverity = Severity.DEBUG;

  /** Called by Logback with the configured name; an unknown name fails configuration. */
  public void setMinSeverity(String name) {
    this.minSeverity = Severity.parse(name);
  }

  public Severity getMinSeverity() {
    return minSeverity;
  }

  @Override
  public FilterReply decide(ILoggingEvent event) {
    return SeverityResolver.resolve(event).isAtLeast(minSeverity)
        ? FilterReply.NEUTRAL
        : FilterReply.DENY;
  }
}
