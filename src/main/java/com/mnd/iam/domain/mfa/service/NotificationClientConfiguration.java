package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.common.logging.SeverityMarkers;
import java.time.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;

/**
 * The switch of ADR-009: {@code iam.notification.client.enabled} (env {@code IAM_NOTIFICATION_API_ENABLED}), default
 * {@code false}. Nothing here exists with the switch OFF. ON with an empty URL or key stops startup; there is no startup
 * call, no health probe, and no readiness dependency on the service.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(name = "iam.notification.client.enabled", havingValue = "true")
class NotificationClientConfiguration {

  private static final Logger log = LoggerFactory.getLogger(NotificationClientConfiguration.class);

  @Bean
  NotificationApiClient notificationApiClient(@Value("${iam.notification.client.base-url:}") String baseUrl,
      @Value("${iam.notification.client.api-key:}") String apiKey,
      @Value("${iam.notification.client.connect-timeout:PT1S}") Duration connectTimeout,
      @Value("${iam.notification.client.total-timeout:PT4S}") Duration totalTimeout) {
    requireSet(baseUrl, "IAM_NOTIFICATION_API_URL");
    requireSet(apiKey, "IAM_NOTIFICATION_API_KEY");
    log.warn("mfa.notification.client.enabled baseUrlSet=true");
    return new NotificationApiClient(baseUrl.strip(), apiKey.strip(), connectTimeout, totalTimeout);
  }

  @Bean
  @Primary
  PhoneOtpDelivery notificationPhoneOtpDelivery(NotificationApiClient client) {
    return new NotificationPhoneOtpDelivery(client);
  }

  @Bean
  @Primary
  EmailDelivery notificationEmailDelivery(NotificationApiClient client,
      @Value("${iam.verification.email.code-ttl:PT10M}") Duration ttl) {
    return new NotificationEmailDelivery(client, ttl.toMinutes());
  }


  /**
   * User decision 2026-12-04 (run-23 answers, item 3): with the switch ON the legacy SMTP sender must not also be
   * configured (ADR-009 D3: one path, no dual-run). "Configured" means {@code iam.smtp.host} (env {@code IAM_SMTP_HOST})
   * is set: it is the only setting that creates {@code SmtpEmailDelivery}; port, credentials, and the from address do
   * nothing alone. The error names the setting, never a value.
   */
  @Bean
  NotificationClientStartupGuard notificationClientStartupGuard(@Value("${iam.smtp.host:}") String smtpHost) {
    if (smtpHost != null && !smtpHost.isBlank()) {
      log.error(SeverityMarkers.CRITICAL,
          "config.startup.failed reason=legacySmtpConfigured setting=iam.smtp.host variable=IAM_SMTP_HOST");
      throw new IllegalStateException(
          "IAM_SMTP_HOST (iam.smtp.host) must be unset while IAM_NOTIFICATION_API_ENABLED is true: unset it, or switch the notification client off");
    }
    return new NotificationClientStartupGuard();
  }

  /** Marker bean: the guard ran. */
  record NotificationClientStartupGuard() {}

  private static void requireSet(String value, String variable) {
    if (value == null || value.isBlank()) {
      log.error("config.startup.failed reason=notificationClientIncomplete variable={}", variable);
      throw new IllegalStateException(variable + " is required when IAM_NOTIFICATION_API_ENABLED is true");
    }
  }
}
