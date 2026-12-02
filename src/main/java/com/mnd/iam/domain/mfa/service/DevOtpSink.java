package com.mnd.iam.domain.mfa.service;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

/**
 * Development and test delivery (E04-T02, user decision 2026-12-02): instead of a provider, the code goes to this
 * process's memory (read by tests through {@link #lastCode}) and, when {@code iam.otp.dev-sink.path} is set, to that
 * file so a developer can read it. The code is never logged. It exists only with {@code iam.otp.dev-sink.enabled=true}
 * and is refused with the {@code prod} profile (startup fails). The channel is reported as {@code ZALO_ZNS}, the only
 * value V003's constraint allows (store-api's {@code LOCAL_MAIL} arrives with E01-T04); the outbox's adapter column
 * says {@code dev_sink}.
 */
@Component
@ConditionalOnProperty(name = "iam.otp.dev-sink.enabled", havingValue = "true")
public class DevOtpSink implements PhoneOtpDelivery {

  private static final Logger log = LoggerFactory.getLogger(DevOtpSink.class);

  private final Map<String, String> lastCodes = new ConcurrentHashMap<>();
  private final Path file;

  DevOtpSink(Environment environment) {
    if (environment.acceptsProfiles(Profiles.of("prod"))) {
      log.error("otp.startup.failed reason=devSinkWithProd action=disableIamOtpDevSink");
      throw new IllegalStateException("iam.otp.dev-sink.enabled is refused with the prod profile");
    }
    String path = environment.getProperty("iam.otp.dev-sink.path", "");
    this.file = path.isBlank() ? null : Path.of(path);
    log.warn("otp.devSink.enabled file={}", file != null);
  }

  @Override
  public String channel() {
    return "ZALO_ZNS";
  }

  @Override
  public String adapter() {
    return "dev_sink";
  }

  @Override
  public String send(String phoneE164, String code, String challengeId) throws OtpDeliveryUnavailableException {
    lastCodes.put(phoneE164, code);
    if (file != null) {
      try {
        Files.writeString(file, Instant.now() + " " + phoneE164 + " " + challengeId + " " + code + System.lineSeparator(),
            StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
      } catch (IOException e) {
        throw new OtpDeliveryUnavailableException("dev sink file is not writable", e);
      }
    }
    log.debug("otp.devSink.delivered challenge={}", challengeId);
    return "dev-" + challengeId;
  }

  /** The last code delivered to the phone in this process, or {@code null}. For tests and local tools. */
  public String lastCode(String phoneE164) {
    return lastCodes.get(phoneE164);
  }
}
