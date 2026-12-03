package com.mnd.iam.domain.mfa.service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

/**
 * Development and test email sink ({@code iam.verification.email.dev-sink.enabled}): keeps the last code per address in
 * memory and logs nothing but the fact. Refused with {@code prod}; the code is never logged.
 */
@Component
@ConditionalOnProperty(name = "iam.verification.email.dev-sink.enabled", havingValue = "true")
class DevEmailSink implements EmailDelivery {

  private static final Logger log = LoggerFactory.getLogger(DevEmailSink.class);

  private final Map<String, String> lastCodes = new ConcurrentHashMap<>();

  DevEmailSink(Environment environment) {
    if (environment.acceptsProfiles(Profiles.of("prod"))) {
      log.error("mfa.email.startup.failed reason=devSinkWithProd action=disableIamVerificationEmailDevSink");
      throw new IllegalStateException("iam.verification.email.dev-sink.enabled is refused with the prod profile");
    }
    log.warn("mfa.email.devSink.enabled");
  }

  @Override
  public String adapter() {
    return "dev_sink";
  }

  @Override
  public void send(String emailAddress, String code, String verificationId) {
    lastCodes.put(emailAddress, code);
  }

  /** For tests: the last code sent to the address. */
  String lastCode(String emailAddress) {
    return lastCodes.get(emailAddress);
  }
}
