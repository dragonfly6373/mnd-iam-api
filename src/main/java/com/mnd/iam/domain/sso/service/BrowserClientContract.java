package com.mnd.iam.domain.sso.service;

import java.util.List;

/**
 * Operator registration of an authorization-code client for a browser or mobile app (E07-T04): a public client
 * (no secret) with PKCE, rotating refresh tokens, and exact redirect URIs. Like {@link MachineClientContract} this is an
 * internal contract with no authorization of its own (confirmed by user decision 2026-12-03): the runbook command or a
 * later platform route decides who may call it. {@code actor} labels the audit line.
 */
public interface BrowserClientContract {

  /** Client setting naming the kind. */
  String KIND = "browser";

  /**
   * Client setting (Boolean) that lets an unknown person create an account at first sign-in through this client (user
   * decision 2026-12-04 (cutover Q2)). Absent means {@code false}. The master switch {@code iam.self-registration.enabled}
   * must be on as well.
   */
  String SELF_REGISTRATION_SETTING = "settings.client.self-registration";

  /**
   * Client setting (Boolean) recording that the client holds the {@code refresh_token} grant (user decision
   * 2026-12-05 (batch), item 11: {@code market-web}; every other client has none unless configured). Absent means false.
   */
  String REFRESH_TOKENS_SETTING = "settings.client.refresh-tokens";

  /**
   * Registers the client: grants {@code authorization_code}, authentication method {@code none}, PKCE required, no
   * consent screen (a first-party app), access tokens 10 minutes, scopes {@code openid} plus any of {@code profile},
   * {@code email}. It gets no refresh token (see the eight-argument form). {@link ClientPolicy} still applies.
   *
   * @param postLogoutRedirectUris where {@code /connect/logout} may send the browser back; same rules as redirect URIs
   * @throws com.mnd.iam.common.exception.BadRequestException for a malformed id, no or invalid redirect URI, or an unknown scope
   * @throws com.mnd.iam.common.exception.ConflictException when the client id exists
   */
  default void registerBrowserClient(String actor, String clientId, String displayName, List<String> redirectUris,
      List<String> postLogoutRedirectUris, List<String> scopes) {
    registerBrowserClient(actor, clientId, displayName, redirectUris, postLogoutRedirectUris, scopes, false);
  }

  /** As the six-argument form, with the self-registration setting of the client ({@code false} there). */
  default void registerBrowserClient(String actor, String clientId, String displayName, List<String> redirectUris,
      List<String> postLogoutRedirectUris, List<String> scopes, boolean selfRegistration) {
    registerBrowserClient(actor, clientId, displayName, redirectUris, postLogoutRedirectUris, scopes, selfRegistration,
        false);
  }

  /**
   * As the seven-argument form, with {@code refreshTokens}: when {@code true} the client also holds the
   * {@code refresh_token} grant and receives a rotating refresh token (public client, PKCE, bound to the client; the
   * idle limit is {@code iam.sso.browser-refresh.idle-timeout}, the chain ends at
   * {@code iam.sso.browser-refresh.absolute-lifetime}). {@code false} gives the client no refresh token.
   */
  void registerBrowserClient(String actor, String clientId, String displayName, List<String> redirectUris,
      List<String> postLogoutRedirectUris, List<String> scopes, boolean selfRegistration, boolean refreshTokens);

  /**
   * Gives an existing browser client the {@code refresh_token} grant, or takes it away (used at startup so a changed
   * configuration value applies to a client registered earlier). Without the grant the client cannot refresh: a presented refresh token is refused
   * ({@code invalid_grant}). {@code NOTICE} when the value changes.
   *
   * @throws com.mnd.iam.common.exception.ResourceNotFoundException when the client does not exist or is not a browser client
   */
  void setRefreshTokens(String actor, String clientId, boolean refreshTokens);

  /**
   * Sets the self-registration setting of an existing browser or Mini App client (used at startup so a changed
   * configuration value takes effect for a client registered earlier). {@code NOTICE} when the value changes.
   *
   * @throws com.mnd.iam.common.exception.ResourceNotFoundException when the client does not exist or is of another kind
   */
  void setSelfRegistration(String actor, String clientId, boolean selfRegistration);
}
