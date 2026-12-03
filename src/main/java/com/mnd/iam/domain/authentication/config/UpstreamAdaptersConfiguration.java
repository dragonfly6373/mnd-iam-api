package com.mnd.iam.domain.authentication.config;

import com.mnd.iam.common.logging.SeverityMarkers;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientProperties;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientPropertiesMapper;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Condition;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import tools.jackson.databind.json.JsonMapper;

/**
 * Apple sign-in (E03-T12) and Zalo web sign-in (E03-T13), off unless their environment variables are set (names in
 * {@code .env.example}; nothing is defaulted). A provider with only some of its variables stops startup in every
 * profile ({@code CRITICAL auth.startup.failed}); a Zalo or Apple address that is local or private with {@code prod} is
 * refused by {@code UpstreamProviderGuard} like any other upstream.
 *
 * <p>When an adapter is configured this class supplies the {@link ClientRegistrationRepository}: the adapters
 * <em>and</em> every registration from {@code spring.security.oauth2.client.*}, which Spring Boot's own repository
 * (it backs off when one exists) would otherwise have provided.
 */
@Configuration(proxyBeanMethods = false)
class UpstreamAdaptersConfiguration {

  private static final Logger log = LoggerFactory.getLogger(UpstreamAdaptersConfiguration.class);

  @Bean
  UpstreamAdapters upstreamAdapters(Environment env, JsonMapper json) {
    UpstreamAdapterSettings settings = UpstreamAdapterSettings.from(env);
    List<String> problems = settings.halfConfiguredProblems();
    if (!problems.isEmpty()) {
      problems.forEach(problem -> log.error("auth.startup.problem detail=\"{}\"", problem));
      log.error(SeverityMarkers.CRITICAL,
          "auth.startup.failed problems={} reason=halfConfiguredUpstream action=setAllOrNoneOfTheProviderVariables",
          problems.size());
      throw new IllegalStateException("Upstream provider configuration is invalid: " + String.join("; ", problems));
    }
    UpstreamAdapters adapters = new UpstreamAdapters(settings,
        settings.zaloConfigured() ? new ZaloWebClient(settings.zaloWeb(), json) : null, Clock.systemUTC());
    log.info("auth.upstream.adapters apple={} zaloWeb={}", settings.appleConfigured(), settings.zaloConfigured());
    return adapters;
  }

  @Bean
  @Conditional(AdapterConfigured.class)
  ClientRegistrationRepository upstreamClientRegistrationRepository(Environment env, UpstreamAdapters adapters) {
    OAuth2ClientProperties properties = Binder.get(env).bind("spring.security.oauth2.client", OAuth2ClientProperties.class)
        .orElseGet(OAuth2ClientProperties::new);
    List<ClientRegistration> all = new ArrayList<>(new OAuth2ClientPropertiesMapper(properties).asClientRegistrations().values());
    all.addAll(adapters.registrations());
    return new InMemoryClientRegistrationRepository(all);
  }

  /** True when at least one adapter has every variable it needs. */
  static final class AdapterConfigured implements Condition {
    @Override
    public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
      return UpstreamAdapterSettings.from(context.getEnvironment()).anyConfigured();
    }
  }
}
