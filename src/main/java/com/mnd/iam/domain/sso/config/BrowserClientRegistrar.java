package com.mnd.iam.domain.sso.config;

import com.mnd.iam.common.exception.ApiException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.common.logging.SeverityMarkers;
import com.mnd.iam.domain.sso.service.BrowserClientContract;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

/**
 * Registers the browser and mobile clients named in configuration at startup (E07-T04), so a deployment needs no runbook
 * command for them. Entry {@code n} of {@code iam.clients.browser[n]} has {@code client-id}, {@code name}, and the lists
 * {@code redirect-uris}, {@code post-logout-redirect-uris}, {@code scopes}, and the optional boolean {@code self-registration} (default {@code false}: only a client with it set lets an unknown person register at first sign-in, and only while {@code iam.self-registration.enabled} is on too; a change applies to a client registered earlier) and the optional boolean {@code refresh-tokens} (default {@code false}: only a client with it set gets the {@code refresh_token} grant and a rotating refresh token, user decision 2026-12-05 (batch) item 11; also applied to a client registered earlier) (environment: {@code IAM_CLIENTS_BROWSER_0_CLIENT_ID},
 * {@code IAM_CLIENTS_BROWSER_0_REDIRECT_URIS=https://a/cb,https://b/cb}, ...). Nothing here is a secret: the clients are
 * public. Idempotent: a client that exists is left as it is (change one with a new client id; the registration contract
 * does not edit). An entry that {@code ClientPolicy} refuses stops startup ({@code ERROR} naming the entry index, then
 * {@code CRITICAL sso.startup.failed}), as every other startup configuration problem does.
 */
@Component
public class BrowserClientRegistrar implements SmartInitializingSingleton {

  static final String PREFIX = "iam.clients.browser";
  static final String ACTOR = "config";

  private static final Logger log = LoggerFactory.getLogger(BrowserClientRegistrar.class);

  /** One configured client. */
  public record Entry(String clientId, String name, List<String> redirectUris, List<String> postLogoutRedirectUris,
      List<String> scopes, Boolean selfRegistration, Boolean refreshTokens) {}

  private final Environment environment;
  private final ObjectProvider<BrowserClientContract> contract;

  public BrowserClientRegistrar(Environment environment, ObjectProvider<BrowserClientContract> contract) {
    this.environment = environment;
    this.contract = contract;
  }

  @Override
  public void afterSingletonsInstantiated() {
    List<Entry> entries = Binder.get(environment).bind(PREFIX, Bindable.listOf(Entry.class)).orElse(List.of());
    if (entries.isEmpty()) {
      return;
    }
    BrowserClientContract registrar = contract.getIfAvailable();
    if (registrar == null) {
      log.debug("sso.browserClient.config.skipped reason=noContract");
      return;
    }
    int problems = 0;
    for (int index = 0; index < entries.size(); index++) {
      Entry entry = entries.get(index);
      try {
        registrar.registerBrowserClient(ACTOR, entry.clientId(), entry.name(), nullToEmpty(entry.redirectUris()),
            nullToEmpty(entry.postLogoutRedirectUris()), nullToEmpty(entry.scopes()),
            Boolean.TRUE.equals(entry.selfRegistration()), Boolean.TRUE.equals(entry.refreshTokens()));
      } catch (ConflictException exists) {
        applySelfRegistration(registrar, index, entry);
        applyRefreshTokens(registrar, index, entry);
        log.info("sso.browserClient.config.present index={} clientId={}", index, LogSafe.id(entry.clientId()));
      } catch (ApiException refused) {
        problems++;
        log.error("sso.startup.problem detail=\"{}[{}] is refused: {}\"", PREFIX, index, refused.getMessage());
      }
    }
    if (problems > 0) {
      log.error(SeverityMarkers.CRITICAL, "sso.startup.failed problems={} reason=browserClientConfig action=fixAndRestart",
          problems);
      throw new IllegalStateException(PREFIX + ": " + problems + " configured client(s) are refused");
    }
  }

  private static void applySelfRegistration(BrowserClientContract registrar, int index, Entry entry) {
    try {
      registrar.setSelfRegistration(ACTOR, entry.clientId(), Boolean.TRUE.equals(entry.selfRegistration()));
    } catch (ApiException notApplicable) {
      log.warn("sso.browserClient.config.selfRegistrationNotApplied index={} clientId={} reason=\"{}\"", index,
          LogSafe.id(entry.clientId()), notApplicable.getMessage());
    }
  }

  private static void applyRefreshTokens(BrowserClientContract registrar, int index, Entry entry) {
    try {
      registrar.setRefreshTokens(ACTOR, entry.clientId(), Boolean.TRUE.equals(entry.refreshTokens()));
    } catch (ApiException notApplicable) {
      log.warn("sso.browserClient.config.refreshTokensNotApplied index={} clientId={} reason=\"{}\"", index,
          LogSafe.id(entry.clientId()), notApplicable.getMessage());
    }
  }

  private static List<String> nullToEmpty(List<String> values) {
    return values == null ? List.of() : values;
  }
}
