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
   * Registers the client: grants {@code authorization_code} and {@code refresh_token}, authentication method
   * {@code none}, PKCE required, no consent screen (a first-party app), access tokens 10 minutes, refresh tokens 8 hours
   * (rotating), scopes {@code openid} plus any of {@code profile}, {@code email}. {@link ClientPolicy} still applies.
   *
   * @param postLogoutRedirectUris where {@code /connect/logout} may send the browser back; same rules as redirect URIs
   * @throws com.mnd.iam.common.exception.BadRequestException for a malformed id, no or invalid redirect URI, or an unknown scope
   * @throws com.mnd.iam.common.exception.ConflictException when the client id exists
   */
  void registerBrowserClient(String actor, String clientId, String displayName, List<String> redirectUris,
      List<String> postLogoutRedirectUris, List<String> scopes);
}
