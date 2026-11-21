package com.mnd.iam.domain.sso.config;

import com.mnd.iam.domain.sso.repository.SigningKeyRepository;
import com.mnd.iam.domain.sso.service.SigningKeyEncryptor;
import com.mnd.iam.domain.sso.service.SigningKeyMaintenanceJob;
import com.mnd.iam.domain.sso.service.SigningKeyRing;
import com.mnd.iam.domain.sso.service.SigningKeyService;
import com.mnd.iam.domain.sso.service.SigningKeySettings;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.time.Clock;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Stored, encrypted, rotating signing keys for chain 1 (E03-T02, ADR-001 D16). JWKS and the
 * chain-1 {@code JwtDecoder} read the published key set; tokens are signed through
 * {@link ActiveKeyJwtEncoder} with the active key only (F33, F34). Both beans also keep Spring
 * Boot from generating an in-memory key (F30).
 */
@Configuration(proxyBeanMethods = false)
public class SigningKeyConfiguration {

  @Bean
  SigningKeyEncryptor signingKeyEncryptor(@Value("${iam.sso.signing-keys.encryption-key:}") String key) {
    return new SigningKeyEncryptor(key);
  }

  @Bean
  SigningKeySettings signingKeySettings(
      @Value("${iam.sso.signing-keys.rotation-interval:P90D}") String rotationInterval,
      @Value("${iam.sso.signing-keys.publish-ahead:PT24H}") String publishAhead,
      @Value("${iam.sso.signing-keys.retired-retention:PT24H}") String retiredRetention) {
    return SigningKeySettings.verify(rotationInterval, publishAhead, retiredRetention);
  }

  /** A {@code Clock} bean, if a test defines one, else the system clock in UTC. */
  @Bean
  SigningKeyService signingKeyService(SigningKeyRepository keys, SigningKeyEncryptor encryptor,
      SigningKeySettings settings, PlatformTransactionManager transactionManager, ObjectProvider<Clock> clock,
      @Value("${iam.sso.signing-keys.recover:}") String recover) {
    return new SigningKeyService(keys, encryptor, settings, new TransactionTemplate(transactionManager),
        clock.getIfAvailable(Clock::systemUTC), recover);
  }

  @Bean
  @ConditionalOnProperty(name = "iam.scheduling.enabled", havingValue = "true", matchIfMissing = true)
  SigningKeyMaintenanceJob signingKeyMaintenanceJob(SigningKeyService keys) {
    return new SigningKeyMaintenanceJob(keys);
  }

  /** The published keys: JWKS and the chain-1 decoder (UserInfo, logout) read this. */
  @Bean
  JWKSource<SecurityContext> jwkSource(SigningKeyRing ring) {
    return (selector, context) -> selector.select(ring.publishedKeys());
  }

  @Bean
  JwtEncoder jwtEncoder(SigningKeyRing ring) {
    return new ActiveKeyJwtEncoder(ring);
  }
}
