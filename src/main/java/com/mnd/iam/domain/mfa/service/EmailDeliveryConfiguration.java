package com.mnd.iam.domain.mfa.service;

import java.util.Properties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mail.javamail.JavaMailSenderImpl;

/**
 * The SMTP adapter (ADR-007, user decision 2026-12-03, Q19). It exists only when {@code IAM_SMTP_HOST} is set; a host
 * without {@code IAM_VERIFICATION_FROM} stops startup. The values come from the environment (variable names are in
 * {@code .env.example}); none is committed. Timeouts are five seconds so a slow server cannot hold a request thread.
 */
@Configuration(proxyBeanMethods = false)
class EmailDeliveryConfiguration {

  private static final Logger log = LoggerFactory.getLogger(EmailDeliveryConfiguration.class);

  @Bean
  @ConditionalOnExpression("!'${iam.smtp.host:}'.isEmpty()")
  EmailDelivery smtpEmailDelivery(
      @Value("${iam.smtp.host:}") String host,
      @Value("${iam.smtp.port:587}") int port,
      @Value("${iam.smtp.username:}") String username,
      @Value("${iam.smtp.password:}") String password,
      @Value("${iam.smtp.starttls:true}") boolean startTls,
      @Value("${iam.verification.email.from:}") String from,
      @Value("${iam.verification.email.code-ttl:PT10M}") java.time.Duration ttl) {
    if (from.isBlank()) {
      log.error("mfa.email.startup.failed reason=missingFrom variable=IAM_VERIFICATION_FROM");
      throw new IllegalStateException("IAM_VERIFICATION_FROM is required when IAM_SMTP_HOST is set");
    }
    JavaMailSenderImpl sender = new JavaMailSenderImpl();
    sender.setHost(host);
    sender.setPort(port);
    if (!username.isBlank()) {
      sender.setUsername(username);
      sender.setPassword(password);
    }
    Properties properties = sender.getJavaMailProperties();
    properties.put("mail.smtp.auth", Boolean.toString(!username.isBlank()));
    properties.put("mail.smtp.starttls.enable", Boolean.toString(startTls));
    properties.put("mail.smtp.connectiontimeout", "5000");
    properties.put("mail.smtp.timeout", "5000");
    properties.put("mail.smtp.writetimeout", "5000");
    log.info("mfa.email.smtp.configured tls={} auth={}", startTls, !username.isBlank());
    return new SmtpEmailDelivery(sender, from, ttl.toMinutes());
  }
}
