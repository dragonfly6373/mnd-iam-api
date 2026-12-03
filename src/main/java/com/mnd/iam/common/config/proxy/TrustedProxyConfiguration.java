package com.mnd.iam.common.config.proxy;

import com.mnd.iam.common.logging.SeverityMarkers;
import java.util.Arrays;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;

/**
 * The trusted-proxy gate (F1). {@code server.forward-headers-strategy=framework} is set in {@code application.properties}
 * (Spring Framework's filter, not Jetty's {@code native} customizer: only the filter can be replaced by a gated one).
 * The list {@code iam.proxy.trusted-addresses} (env {@code IAM_TRUSTED_PROXIES}; literal addresses or CIDR blocks,
 * comma-separated) is empty by default, so nothing is trusted; the {@code dev} profile trusts loopback. A bad entry
 * stops startup. Because the filter bean is ours, Spring Boot's own unconditional one backs off.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class TrustedProxyConfiguration {

  private static final Logger log = LoggerFactory.getLogger(TrustedProxyConfiguration.class);

  @Bean
  FilterRegistrationBean<TrustedProxyForwardedHeaderFilter> trustedProxyForwardedHeaderFilter(Environment env) {
    List<String> trusted = Arrays.stream(env.getProperty("iam.proxy.trusted-addresses", "").split(","))
        .map(String::trim).filter(s -> !s.isEmpty()).toList();
    TrustedProxyForwardedHeaderFilter filter;
    try {
      filter = new TrustedProxyForwardedHeaderFilter(trusted);
    } catch (IllegalArgumentException e) {
      log.error("Startup refused: {}", e.getMessage());
      log.error(SeverityMarkers.CRITICAL, "config.startup.failed: iam.proxy.trusted-addresses is invalid");
      throw e;
    }
    log.info(SeverityMarkers.NOTICE, "proxy.trust.configured: {} trusted proxy address entries ({})", trusted.size(),
        trusted.isEmpty() ? "forwarded headers are ignored from every peer" : "forwarded headers honoured from them only");
    FilterRegistrationBean<TrustedProxyForwardedHeaderFilter> registration = new FilterRegistrationBean<>(filter);
    // First of all: the rate limit (HIGHEST_PRECEDENCE + 50) and Spring Security read the address and scheme after it.
    registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
    return registration;
  }
}
