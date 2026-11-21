package com.mnd.iam.domain.sso.repository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/** E03-T01 OD4-A: client secrets are stored and accepted only as bcrypt digests. */
class DigestingRegisteredClientRepositoryTest {

  private static final String LOGGER = DigestingRegisteredClientRepository.class.getName();
  private static final String AUDIT = "audit.sso.client";

  @RegisterExtension final LogCapture logs = new LogCapture();

  private final RegisteredClientRepository delegate = mock(RegisteredClientRepository.class);
  private final PasswordEncoder encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
  private final DigestingRegisteredClientRepository repository = new DigestingRegisteredClientRepository(delegate, encoder);

  @Test
  void aRawSecretIsStoredAsABcryptDigest() {
    String raw = "raw-secret-" + UUID.randomUUID();
    repository.save(client("pos-1", raw));
    ArgumentCaptor<RegisteredClient> saved = ArgumentCaptor.forClass(RegisteredClient.class);
    verify(delegate).save(saved.capture());
    assertThat(saved.getValue().getClientSecret()).startsWith("{bcrypt}").doesNotContain(raw);
    assertThat(encoder.matches(raw, saved.getValue().getClientSecret())).isTrue();
    assertThat(logs.assertLogged(Severity.NOTICE, AUDIT, "sso.client.saved clientId=pos-1 registeredClientId=rc-pos-1")
        .getFormattedMessage()).endsWith("secret=digested");
    logs.assertNotContains(raw, saved.getValue().getClientSecret());
  }

  @Test
  void aDigestIsKeptAndAPublicClientHasNoSecret() {
    String digest = encoder.encode("already-digested");
    repository.save(client("svc-1", digest));
    repository.save(client("spa-1", null));
    ArgumentCaptor<RegisteredClient> saved = ArgumentCaptor.forClass(RegisteredClient.class);
    verify(delegate, org.mockito.Mockito.times(2)).save(saved.capture());
    assertThat(saved.getAllValues().get(0).getClientSecret()).isEqualTo(digest);
    assertThat(saved.getAllValues().get(1).getClientSecret()).isNull();
    assertThat(logs.assertLogged(Severity.NOTICE, AUDIT, "sso.client.saved clientId=svc-1").getFormattedMessage())
        .endsWith("secret=digest");
    assertThat(logs.assertLogged(Severity.NOTICE, AUDIT, "sso.client.saved clientId=spa-1").getFormattedMessage())
        .endsWith("secret=none");
  }

  @ParameterizedTest
  @ValueSource(strings = {"{noop}plain", "{pbkdf2}abc", "{sha256}abc"})
  void otherEncodingsAreRefusedOnSave(String secret) {
    assertThatThrownBy(() -> repository.save(client("bad-1", secret))).isInstanceOf(IllegalArgumentException.class);
    verify(delegate, never()).save(any());
    logs.assertLogged(Severity.WARNING, LOGGER, "sso.client.save.rejected clientId=bad-1 reason=secretNotDigested");
    logs.assertNotContains(secret);
  }

  @ParameterizedTest
  @ValueSource(strings = {"{noop}plain-at-rest", "plain-at-rest"})
  void aStoredSecretThatIsNotADigestIsRefusedOnLoad(String secret) {
    when(delegate.findByClientId("legacy")).thenReturn(client("legacy", secret));
    when(delegate.findById("rc-legacy")).thenReturn(client("legacy", secret));
    assertThat(repository.findByClientId("legacy")).isNull();
    assertThat(repository.findById("rc-legacy")).isNull();
    logs.assertLogged(Severity.CRITICAL, LOGGER, "sso.client.secret_not_digested clientId=legacy");
    logs.assertNotContains(secret);
  }

  @Test
  void aStoredDigestIsReturned() {
    RegisteredClient stored = client("svc-2", encoder.encode("x"));
    when(delegate.findByClientId("svc-2")).thenReturn(stored);
    assertThat(repository.findByClientId("svc-2")).isSameAs(stored);
    assertThat(repository.findByClientId("missing")).isNull();
  }

  private static RegisteredClient client(String clientId, String secret) {
    RegisteredClient.Builder builder = RegisteredClient.withId("rc-" + clientId)
        .clientId(clientId)
        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS);
    if (secret != null) {
      builder.clientSecret(secret).clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
    } else {
      builder.clientAuthenticationMethod(ClientAuthenticationMethod.NONE);
    }
    return builder.build();
  }
}
