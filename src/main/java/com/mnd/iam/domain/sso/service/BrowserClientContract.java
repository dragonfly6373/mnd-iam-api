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
   * Registers the client: grants {@code authorization_code} and {@code refresh_token}, authentication method
   * {@code none}, PKCE required, no consent screen (a first-party app), access tokens 10 minutes, refresh tokens 8 hours
   * (rotating), scopes {@code openid} plus any of {@code profile}, {@code email}. {@link ClientPolicy} still applies.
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
  void registerBrowserClient(String actor, String clientId, String displayName, List<String> redirectUris,
      List<String> postLogoutRedirectUris, List<String> scopes, boolean selfRegistration);

  /**
   * Sets the self-registration setting of an existing browser or Mini App client (used at startup so a changed
   * configuration value takes effect for a client registered earlier). {@code NOTICE} when the value changes.
   *
   * @throws com.mnd.iam.common.exception.ResourceNotFoundException when the client does not exist or is of another kind
   */
  void setSelfRegistration(String actor, String clientId, boolean selfRegistration);
}
