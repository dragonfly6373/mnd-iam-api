package com.mnd.iam.domain.sso.config;

import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.SeverityMarkers;
import java.time.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

/**
 * The development-only {@code login-test} public client of the static login test page (E03-T09, TL4): authorization
 * code with PKCE, rotating refresh tokens, redirect URIs {@code http://localhost:5173/} and
 * {@code http://127.0.0.1:5173/} only. Created at startup when {@code iam.dev.login-test-client.enabled=true}, never by a
 * migration. With the {@code prod} profile the setting stops startup ({@code ERROR} naming it, then
 * {@code CRITICAL sso.startup.failed}); the client is never registered there. The registration goes through the
 * client repository, so {@code ClientPolicy} still applies. Idempotent: an existing client is left as it is.
 */
@Component
public class DevLoginTestClientRegistrar implements SmartInitializingSingleton {

  public static final String PROPERTY = "iam.dev.login-test-client.enabled";
  public static final String CLIENT_ID = "login-test";

  private static final Logger log = LoggerFactory.getLogger(DevLoginTestClientRegistrar.class);
  private static final Logger audit = AuditLoggers.get("sso", "client");

  private final org.springframework.beans.factory.ObjectProvider<RegisteredClientRepository> clients;
  private final boolean enabled;
  private final boolean prod;

  public DevLoginTestClientRegistrar(org.springframework.beans.factory.ObjectProvider<RegisteredClientRepository> clients,
      Environment environment, @Value("${" + PROPERTY + ":false}") boolean enabled) {
    this.clients = clients;
    this.enabled = enabled;
    this.prod = environment.matchesProfiles("prod");
  }

  @Override
  public void afterSingletonsInstantiated() {
    if (!enabled) {
      return;
    }
    if (prod) {
      log.error("sso.startup.problem detail=\"{} is true, which is refused with the prod profile\"", PROPERTY);
      log.error(SeverityMarkers.CRITICAL, "sso.startup.failed problems=1 reason=devClientInProd action=fixAndRestart");
      throw new IllegalStateException(PROPERTY + " is refused with the prod profile");
    }
    RegisteredClientRepository repository = clients.getIfAvailable();
    if (repository == null) {
      log.debug("sso.devClient.skipped reason=noClientRepository");
      return;
    }
    if (repository.findByClientId(CLIENT_ID) != null) {
      log.debug("sso.devClient.present clientId={}", CLIENT_ID);
      return;
    }
    repository.save(RegisteredClient.withId(java.util.UUID.randomUUID().toString())
        .clientId(CLIENT_ID)
        .clientName("Static login test page (development only)")
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
        .redirectUri("http://localhost:5173/")
        .redirectUri("http://127.0.0.1:5173/")
        .postLogoutRedirectUri("http://localhost:5173/")
        .postLogoutRedirectUri("http://127.0.0.1:5173/")
        .scope("openid").scope("profile").scope("email")
        .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false)
            .setting(com.mnd.iam.domain.sso.service.BrowserClientContract.SELF_REGISTRATION_SETTING, true).build())
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(10))
            .refreshTokenTimeToLive(Duration.ofHours(8)).reuseRefreshTokens(false).build())
        .build());
    audit.info("devClient.registered clientId={} publicClient=true", CLIENT_ID);
    log.warn("sso.devClient.enabled clientId={} note=\"development only\"", CLIENT_ID);
  }
}
