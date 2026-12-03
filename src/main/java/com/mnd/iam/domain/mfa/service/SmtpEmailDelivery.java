package com.mnd.iam.domain.mfa.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;

/**
 * SMTP delivery through {@code spring-boot-starter-mail} (ADR-007). Built by {@link EmailDeliveryConfiguration} only when
 * {@code iam.smtp.host} and {@code iam.verification.email.from} are set (env {@code IAM_SMTP_HOST},
 * {@code IAM_VERIFICATION_FROM}). The message holds the code and nothing else personal; neither is ever logged.
 */
final class SmtpEmailDelivery implements EmailDelivery {

  private static final Logger log = LoggerFactory.getLogger(SmtpEmailDelivery.class);

  private final JavaMailSender sender;
  private final String from;
  private final long ttlMinutes;

  SmtpEmailDelivery(JavaMailSender sender, String from, long ttlMinutes) {
    this.sender = sender;
    this.from = from;
    this.ttlMinutes = ttlMinutes;
  }

  @Override
  public String adapter() {
    return "smtp";
  }

  @Override
  public void send(String emailAddress, String code, String verificationId) throws OtpDeliveryUnavailableException {
    SimpleMailMessage message = new SimpleMailMessage();
    message.setFrom(from);
    message.setTo(emailAddress);
    message.setSubject("Your verification code");
    message.setText("Your verification code is " + code + ". It expires in " + ttlMinutes
        + " minutes. If you did not ask for it, ignore this message.");
    try {
      sender.send(message);
    } catch (MailException failed) {
      log.warn("mfa.email.delivery.failed adapter=smtp verification={} cause={}", verificationId,
          failed.getClass().getSimpleName());
      throw new OtpDeliveryUnavailableException("SMTP delivery failed", failed);
    }
  }
}
