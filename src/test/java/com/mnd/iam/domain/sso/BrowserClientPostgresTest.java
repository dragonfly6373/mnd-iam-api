package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.sso.service.BrowserClientContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/** E07-T04: registering the authorization-code client of a browser app, through the contract and the authorize endpoint. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class BrowserClientPostgresTest {

  private static final String REDIRECT = "https://admin.example.com/auth/callback";
  private static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @LocalServerPort int port;
  @Autowired BrowserClientContract browserClients;
  @Autowired RegisteredClientRepository clients;
  @Autowired com.mnd.iam.domain.authentication.service.ClientSelfRegistrationPolicy policy;

  private static String id() {
    return "admin-" + UUID.randomUUID().toString().substring(0, 12);
  }

  @Test
  void aBrowserClientIsPublicWithPkceNoRefreshGrantByDefaultAndTheRequestedScopes() {
    String id = id();
    browserClients.registerBrowserClient("test", id, "Admin app", List.of(REDIRECT),
        List.of("https://admin.example.com/"), List.of("profile", "email"));

    RegisteredClient client = clients.findByClientId(id);
    assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.NONE);
    assertThat(client.getClientSecret()).isNull();
    assertThat(client.getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.AUTHORIZATION_CODE);
    assertThat(client.getClientSettings().<Boolean>getSetting(BrowserClientContract.REFRESH_TOKENS_SETTING)).isFalse();
    assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
    assertThat(client.getClientSettings().isRequireAuthorizationConsent()).isFalse();
    assertThat(client.getTokenSettings().isReuseRefreshTokens()).isFalse();
    assertThat(client.getTokenSettings().getAccessTokenTimeToLive()).isEqualTo(Duration.ofMinutes(10));
    assertThat(client.getTokenSettings().getRefreshTokenTimeToLive()).isEqualTo(Duration.ofHours(8));
    assertThat(client.getScopes()).containsExactlyInAnyOrder("openid", "profile", "email");
    assertThat(client.getRedirectUris()).containsExactly(REDIRECT);
    assertThat(client.getPostLogoutRedirectUris()).containsExactly("https://admin.example.com/");
    logs.assertLogged(Severity.NOTICE, "audit.sso.browser_client", "sso.browserClient.registered clientId=");
  }

  @Test
  void aBrowserClientConfiguredForRefreshTokensHoldsTheGrantAndRotates() {
    String id = id();
    browserClients.registerBrowserClient("test", id, "Market web", List.of(REDIRECT), List.of(), List.of("profile"),
        true, true);
    RegisteredClient client = clients.findByClientId(id);
    assertThat(client.getAuthorizationGrantTypes()).containsExactlyInAnyOrder(AuthorizationGrantType.AUTHORIZATION_CODE,
        AuthorizationGrantType.REFRESH_TOKEN);
    assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.NONE);
    assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
    assertThat(client.getTokenSettings().isReuseRefreshTokens()).isFalse();
    assertThat(client.getTokenSettings().getRefreshTokenTimeToLive()).isEqualTo(Duration.ofHours(8));

    browserClients.setRefreshTokens("test", id, false);
    assertThat(clients.findByClientId(id).getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.AUTHORIZATION_CODE);
    logs.assertLogged(Severity.NOTICE, "audit.sso.browser_client", "sso.browserClient.refreshTokens clientId=");
    browserClients.setRefreshTokens("test", id, true);
    assertThat(clients.findByClientId(id).getAuthorizationGrantTypes()).contains(AuthorizationGrantType.REFRESH_TOKEN);
  }

  @Test
  void selfRegistrationIsOffByDefaultAndTheSettingCanBeChangedForAnExistingClient() {
    String id = id();
    browserClients.registerBrowserClient("test", id, null, List.of(REDIRECT), List.of(), List.of());
    assertThat(policy.allows(id)).isFalse();
    assertThat(policy.allows("no-such-client")).isFalse();
    assertThat(policy.allows(null)).isFalse();

    browserClients.setSelfRegistration("test", id, true);
    assertThat(policy.allows(id)).isTrue();
    logs.assertLogged(Severity.NOTICE, "audit.sso.browser_client", "sso.browserClient.selfRegistration clientId=" + id
        + " actor=test selfRegistration=true");
    browserClients.setSelfRegistration("test", id, false);
    assertThat(policy.allows(id)).isFalse();

    String other = id();
    browserClients.registerBrowserClient("test", other, null, List.of(REDIRECT), List.of(), List.of(), true);
    assertThat(policy.allows(other)).isTrue();
    assertThat(clients.findByClientId(other).getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.NONE);
    org.assertj.core.api.Assertions.assertThatThrownBy(() -> browserClients.setSelfRegistration("test", "no-such-client", true))
        .isInstanceOf(com.mnd.iam.common.exception.ResourceNotFoundException.class);
  }

  @Test
  void theRegisteredClientStartsAnAuthorizationRequestAndAnotherRedirectUriIsRefused() {
    String id = id();
    browserClients.registerBrowserClient("test", id, null, List.of(REDIRECT), List.of(), List.of());
    String base = "http://localhost:" + port;

    HttpResponse<String> accepted = new BrowserSession().get(authorize(base, id, REDIRECT));
    assertThat(accepted.statusCode()).as("to the sign-in page").isIn(200, 302);
    assertThat(accepted.statusCode() == 302 ? BrowserSession.location(accepted) : accepted.uri().toString())
        .contains("/login");

    HttpResponse<String> refused = new BrowserSession().get(authorize(base, id, "https://evil.example.com/cb"));
    assertThat(refused.statusCode()).isEqualTo(400);
    assertThat(refused.headers().firstValue("Location")).isEmpty();
  }

  @Test
  void unsafeOrMalformedRegistrationsAreBadRequestsAndNothingIsSaved() {
    String id = id();
    for (String redirect : List.of("http://app.example.com/cb", "https://app.example.com/*", "javascript:alert(1)")) {
      assertThatThrownBy(() -> browserClients.registerBrowserClient("test", id, null, List.of(redirect), List.of(), List.of()))
          .as(redirect).isInstanceOf(BadRequestException.class);
    }
    assertThatThrownBy(() -> browserClients.registerBrowserClient("test", id, null, List.of(), List.of(), List.of()))
        .isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> browserClients.registerBrowserClient("test", id, null, List.of(REDIRECT), List.of(),
        List.of("admin")))
        .isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> browserClients.registerBrowserClient("test", id, null, List.of(REDIRECT),
        List.of("http://evil.example.com/"), List.of()))
        .as("a post-logout URI follows the redirect rules").isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> browserClients.registerBrowserClient("test", "X", null, List.of(REDIRECT), List.of(), List.of()))
        .isInstanceOf(BadRequestException.class);
    assertThat(clients.findByClientId(id)).isNull();
  }

  @Test
  void aSecondRegistrationOfTheSameIdIsAConflict() {
    String id = id();
    browserClients.registerBrowserClient("test", id, null, List.of(REDIRECT), List.of(), List.of());
    assertThatThrownBy(() -> browserClients.registerBrowserClient("test", id, null, List.of(REDIRECT), List.of(), List.of()))
        .isInstanceOf(ConflictException.class);
  }

  private static String authorize(String base, String clientId, String redirect) {
    return base + "/oauth2/authorize?response_type=code&client_id=" + clientId + "&scope=openid&redirect_uri="
        + URLEncoder.encode(redirect, StandardCharsets.UTF_8) + "&state=s1&code_challenge=" + CHALLENGE
        + "&code_challenge_method=S256";
  }
}
