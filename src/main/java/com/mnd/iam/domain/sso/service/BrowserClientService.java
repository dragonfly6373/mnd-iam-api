package com.mnd.iam.domain.sso.service;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Service;

/**
 * {@link BrowserClientContract}. The saved client passes through {@code DigestingRegisteredClientRepository}, so
 * {@link ClientPolicy} (exact {@code https}/loopback redirect URIs, PKCE, rotating refresh tokens, lifetime caps) is
 * enforced there; this service only turns a policy refusal into a {@code 400}.
 *
 * <p>Logging: {@code NOTICE} on {@code audit.sso.browser_client} for a registration (client id, actor, counts); refusals are
 * {@code INFO} with a reason; URIs are not logged.
 */
@Service
class BrowserClientService implements BrowserClientContract {

  /** Confirmed by user decision 2026-12-03 (E): the first-party browser lifetimes (the dev {@code login-test} client uses the same). */
  static final Duration ACCESS_TOKEN_TTL = Duration.ofMinutes(10);
  /** Idle limit of a refresh token when {@code iam.sso.browser-refresh.idle-timeout} is unset: the 8 hours of decision 2026-12-03 (E). */
  static final Duration DEFAULT_IDLE_TIMEOUT = Duration.ofHours(8);
  static final Set<String> ALLOWED_SCOPES = Set.of("openid", "profile", "email");

  private static final Logger log = LoggerFactory.getLogger(BrowserClientService.class);
  private static final Logger audit = AuditLoggers.get("sso", "browser_client");

  private final RegisteredClientRepository clients;
  private final Duration idleTimeout;

  BrowserClientService(RegisteredClientRepository clients,
      @org.springframework.beans.factory.annotation.Value("${iam.sso.browser-refresh.idle-timeout:PT8H}") Duration idleTimeout) {
    this.idleTimeout = idleTimeout;
    this.clients = clients;
  }

  @Override
  public void registerBrowserClient(String actor, String clientId, String displayName, List<String> redirectUris,
      List<String> postLogoutRedirectUris, List<String> scopes, boolean selfRegistration, boolean refreshTokens) {
    log.debug("sso.browserClient.register.start clientId={}", LogSafe.id(clientId));
    if (clientId == null || !MachineClientService.CLIENT_ID.matcher(clientId).matches()) {
      throw rejected("invalidClientId", "clientId: must match " + MachineClientService.CLIENT_ID.pattern());
    }
    if (redirectUris == null || redirectUris.isEmpty()) {
      throw rejected("noRedirectUri", "redirectUris: at least one exact redirect URI is required");
    }
    Set<String> granted = new LinkedHashSet<>();
    granted.add("openid");
    if (scopes != null) {
      for (String scope : scopes) {
        if (scope == null || !ALLOWED_SCOPES.contains(scope)) {
          throw rejected("unknownScope", "scopes: only openid, profile, and email are allowed");
        }
        granted.add(scope);
      }
    }
    if (clients.findByClientId(clientId) != null) {
      log.info("sso.browserClient.rejected status=409 reason=duplicateClientId");
      throw new ConflictException("A client with this id already exists");
    }
    RegisteredClient.Builder client = RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId(clientId)
        .clientName(displayName == null || displayName.isBlank() ? clientId : displayName.strip())
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .scopes(scopeSet -> scopeSet.addAll(granted))
        .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false)
            .setting(MachineClientContract.KIND_SETTING, KIND)
            .setting(SELF_REGISTRATION_SETTING, selfRegistration)
            .setting(REFRESH_TOKENS_SETTING, refreshTokens).build())
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(ACCESS_TOKEN_TTL)
            .refreshTokenTimeToLive(idleTimeout).reuseRefreshTokens(false).build());
    if (refreshTokens) {
      client.authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN);
    }
    redirectUris.forEach(client::redirectUri);
    if (postLogoutRedirectUris != null) {
      postLogoutRedirectUris.forEach(client::postLogoutRedirectUri);
    }
    try {
      clients.save(client.build());
    } catch (IllegalArgumentException refused) {
      // ClientPolicy named the violations (without secrets) in the message.
      log.info("sso.browserClient.rejected status=400 reason=policy");
      throw new BadRequestException(refused.getMessage());
    }
    audit.info("sso.browserClient.registered clientId={} actor={} redirectUris={} postLogoutRedirectUris={} scopes={} selfRegistration={} refreshTokens={}",
        LogSafe.id(clientId), LogSafe.id(actor), redirectUris.size(),
        postLogoutRedirectUris == null ? 0 : postLogoutRedirectUris.size(), granted, selfRegistration, refreshTokens);
  }

  @Override
  public void setSelfRegistration(String actor, String clientId, boolean selfRegistration) {
    log.debug("sso.browserClient.selfRegistration.start clientId={}", LogSafe.id(clientId));
    RegisteredClient existing = clientId == null ? null : clients.findByClientId(clientId);
    String kind = existing == null ? null : existing.getClientSettings().getSetting(MachineClientContract.KIND_SETTING);
    if (existing == null || !(KIND.equals(kind) || MachineClientContract.KIND_MINI_APP.equals(kind))) {
      log.info("sso.browserClient.rejected status=404 reason=unknownClient");
      throw new ResourceNotFoundException("No browser or Mini App client with this id");
    }
    if (Boolean.valueOf(selfRegistration).equals(existing.getClientSettings().getSetting(SELF_REGISTRATION_SETTING))) {
      log.debug("sso.browserClient.selfRegistration.unchanged clientId={}", LogSafe.id(clientId));
      return;
    }
    clients.save(RegisteredClient.from(existing)
        .clientSettings(ClientSettings.withSettings(existing.getClientSettings().getSettings())
            .setting(SELF_REGISTRATION_SETTING, selfRegistration).build())
        .build());
    audit.info("sso.browserClient.selfRegistration clientId={} actor={} selfRegistration={}", LogSafe.id(clientId),
        LogSafe.id(actor), selfRegistration);
  }

  @Override
  public void setRefreshTokens(String actor, String clientId, boolean refreshTokens) {
    log.debug("sso.browserClient.refreshTokens.start clientId={}", LogSafe.id(clientId));
    RegisteredClient existing = clientId == null ? null : clients.findByClientId(clientId);
    if (existing == null || !KIND.equals(existing.getClientSettings().getSetting(MachineClientContract.KIND_SETTING))) {
      log.info("sso.browserClient.rejected status=404 reason=unknownClient");
      throw new ResourceNotFoundException("No browser client with this id");
    }
    boolean has = existing.getAuthorizationGrantTypes().contains(AuthorizationGrantType.REFRESH_TOKEN);
    if (has == refreshTokens) {
      log.debug("sso.browserClient.refreshTokens.unchanged clientId={}", LogSafe.id(clientId));
      return;
    }
    RegisteredClient.Builder changed = RegisteredClient.from(existing)
        .authorizationGrantTypes(grants -> {
          if (refreshTokens) {
            grants.add(AuthorizationGrantType.REFRESH_TOKEN);
          } else {
            grants.remove(AuthorizationGrantType.REFRESH_TOKEN);
          }
        })
        .clientSettings(ClientSettings.withSettings(existing.getClientSettings().getSettings())
            .setting(REFRESH_TOKENS_SETTING, refreshTokens).build());
    if (refreshTokens) {
      changed.tokenSettings(TokenSettings.withSettings(existing.getTokenSettings().getSettings())
          .refreshTokenTimeToLive(idleTimeout).reuseRefreshTokens(false).build());
    }
    try {
      clients.save(changed.build());
    } catch (IllegalArgumentException refused) {
      log.info("sso.browserClient.rejected status=400 reason=policy");
      throw new BadRequestException(refused.getMessage());
    }
    audit.info("sso.browserClient.refreshTokens clientId={} actor={} refreshTokens={}", LogSafe.id(clientId),
        LogSafe.id(actor), refreshTokens);
  }

  private static BadRequestException rejected(String reason, String message) {
    log.info("sso.browserClient.rejected status=400 reason={}", reason);
    return new BadRequestException(message);
  }
}
