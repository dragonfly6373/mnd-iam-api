package com.mnd.iam.domain.mfa.service;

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

  private static void requireSet(String value, String variable) {
    if (value == null || value.isBlank()) {
      log.error("config.startup.failed reason=notificationClientIncomplete variable={}", variable);
      throw new IllegalStateException(variable + " is required when IAM_NOTIFICATION_API_ENABLED is true");
    }
  }
}
