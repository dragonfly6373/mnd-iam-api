package com.mnd.iam.domain.sso.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.sso.repository.DigestingRegisteredClientRepository;
import com.mnd.iam.domain.sso.service.ClientPolicy;
import com.mnd.iam.testsupport.LogCapture;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/** E03-T09: the development {@code login-test} client exists only when enabled, never with {@code prod}. */
class DevLoginTestClientRegistrarTest {

  @RegisterExtension final LogCapture logs = new LogCapture();

  private static RegisteredClientRepository repository(boolean prodPolicy) {
    // A bootstrap client keeps the in-memory delegate non-empty (it refuses an empty list).
    RegisteredClient other = RegisteredClient.withId("x").clientId("other")
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri("https://example.com/cb").build();
    return new DigestingRegisteredClientRepository(new InMemoryRegisteredClientRepository(other),
        PasswordEncoderFactories.createDelegatingPasswordEncoder(),
        new ClientPolicy(ClientPolicy.maxAccessTokenTtl(Duration.ofHours(24)), prodPolicy));
  }

  private static DevLoginTestClientRegistrar registrar(RegisteredClientRepository repository, boolean enabled,
      boolean prod) {
    DefaultListableBeanFactory factory = new DefaultListableBeanFactory();
    factory.registerSingleton("clients", repository);
    MockEnvironment environment = new MockEnvironment();
    if (prod) {
      environment.setActiveProfiles("prod");
    }
    return new DevLoginTestClientRegistrar(factory.getBeanProvider(RegisteredClientRepository.class), environment,
        enabled);
  }

  @Test
  void registersAPublicPkceClientWithTheTwoLocalRedirectUrisOnly() {
    RegisteredClientRepository repository = repository(false);

    registrar(repository, true, false).afterSingletonsInstantiated();

    RegisteredClient client = repository.findByClientId("login-test");
    assertThat(client).isNotNull();
    assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.NONE);
    assertThat(client.getClientSecret()).isNull();
    assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
    assertThat(client.getRedirectUris()).containsExactlyInAnyOrder("http://localhost:5173/", "http://127.0.0.1:5173/");
    assertThat(client.getAuthorizationGrantTypes())
        .containsExactlyInAnyOrder(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN);
    logs.assertLogged(Severity.NOTICE, "audit.sso.client", "devClient.registered clientId=login-test");
  }

  @Test
  void isIdempotent() {
    RegisteredClientRepository repository = repository(false);
    DevLoginTestClientRegistrar registrar = registrar(repository, true, false);

    registrar.afterSingletonsInstantiated();
    String id = repository.findByClientId("login-test").getId();
    registrar.afterSingletonsInstantiated();

    assertThat(repository.findByClientId("login-test").getId()).isEqualTo(id);
  }

  @Test
  void doesNothingWhenDisabled() {
    RegisteredClientRepository repository = repository(false);

    registrar(repository, false, false).afterSingletonsInstantiated();
    registrar(repository, false, true).afterSingletonsInstantiated();

    assertThat(repository.findByClientId("login-test")).isNull();
  }

  @Test
  void enabledWithProdStopsStartupAndRegistersNothing() {
    RegisteredClientRepository repository = repository(true);

    assertThatThrownBy(() -> registrar(repository, true, true).afterSingletonsInstantiated())
        .isInstanceOf(IllegalStateException.class).hasMessageContaining("iam.dev.login-test-client.enabled");

    assertThat(repository.findByClientId("login-test")).isNull();
    logs.assertLogged(Severity.ERROR, "com.mnd.iam.domain.sso.config.DevLoginTestClientRegistrar",
        "sso.startup.problem detail=\"iam.dev.login-test-client.enabled");
    logs.assertLogged(Severity.CRITICAL, "com.mnd.iam.domain.sso.config.DevLoginTestClientRegistrar", "sso.startup.failed");
  }
}
