package com.mnd.iam.common.config.startup;

import com.mnd.iam.common.logging.SeverityMarkers;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

/**
 * Validates the secrets and settings that a feature would otherwise discover at request time (E06-T01, store-api SAD §14
 * issue #7). Rules, all naming the variable and never its value:
 *
 * <ul>
 *   <li>{@code IAM_MFA_ENCRYPTION_SECRET} and {@code IAM_VERIFICATION_CODE_HMAC_SECRET}: at least 32 UTF-8 bytes. A
 *       value that is set but too short stops startup in every profile; a blank one stops startup with {@code prod} and
 *       is a {@code WARNING} otherwise (the feature answers {@code 503} until it is set).
 *   <li>{@code IAM_DB_PASSWORD}: required with {@code prod}.
 * </ul>
 *
 * The issuer, the token digest key, the signing-key encryption key, and the CORS origins are verified by their own
 * owners at startup (E03-T01, E03-T02, E03-T04); upstream provider secrets by the authentication domain's guard. Any
 * problem is an {@code ERROR} each, then {@code CRITICAL config.startup.failed}, then an exception.
 */
@Component
public class StartupConfigurationVerifier implements SmartInitializingSingleton {

  static final int MIN_SECRET_BYTES = 32;

  private static final Logger log = LoggerFactory.getLogger(StartupConfigurationVerifier.class);

  private final Environment environment;

  public StartupConfigurationVerifier(Environment environment) {
    this.environment = environment;
  }

  @Override
  public void afterSingletonsInstantiated() {
    verify(environment, environment.matchesProfiles("prod"));
  }

  /** @throws IllegalStateException when a rule is broken */
  static void verify(Environment environment, boolean prod) {
    List<String> problems = new ArrayList<>();
    List<String> warnings = new ArrayList<>();
    secret(environment, "iam.mfa.encryption-secret", "IAM_MFA_ENCRYPTION_SECRET", prod, problems, warnings);
    secret(environment, "iam.verification.code.hmac-secret", "IAM_VERIFICATION_CODE_HMAC_SECRET", prod, problems, warnings);
    if (prod && isBlank(environment.getProperty("spring.datasource.password"))) {
      problems.add("IAM_DB_PASSWORD is required with the prod profile");
    }
    warnings.forEach(warning -> log.warn("config.startup.degraded detail=\"{}\"", warning));
    if (!problems.isEmpty()) {
      problems.forEach(problem -> log.error("config.startup.problem detail=\"{}\"", problem));
      log.error(SeverityMarkers.CRITICAL,
          "config.startup.failed problems={} reason=invalidConfiguration action=fixAndRestart", problems.size());
      throw new IllegalStateException("Configuration is invalid: " + String.join("; ", problems));
    }
    log.debug("config.startup.verified prod={}", prod);
  }

  private static void secret(Environment environment, String property, String variable, boolean prod, List<String> problems,
      List<String> warnings) {
    String value = environment.getProperty(property);
    if (isBlank(value)) {
      if (prod) {
        problems.add(variable + " is not set");
      } else {
        warnings.add(variable + " is not set; the features that need it answer 503 until it is");
      }
    } else if (value.getBytes(StandardCharsets.UTF_8).length < MIN_SECRET_BYTES) {
      problems.add(variable + " is shorter than " + MIN_SECRET_BYTES + " bytes");
    }
  }

  private static boolean isBlank(String value) {
    return value == null || value.isBlank();
  }
}
