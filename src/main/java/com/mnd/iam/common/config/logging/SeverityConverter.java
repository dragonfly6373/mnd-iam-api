package com.mnd.iam.common.config.logging;

import ch.qos.logback.classic.pattern.ClassicConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;

/** The {@code %severity} conversion word of the text format: the resolved severity name. */
public class SeverityConverter extends ClassicConverter {

  @Override
  public String convert(ILoggingEvent event) {
    return SeverityResolver.resolve(event).name();
  }
}
