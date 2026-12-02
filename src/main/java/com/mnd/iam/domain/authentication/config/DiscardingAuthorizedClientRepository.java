package com.mnd.iam.domain.authentication.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;

/**
 * Keeps no upstream tokens (E03-T03): sign-in only needs the upstream's identity statement once. The
 * default repository would store the upstream access and refresh tokens in the HTTP session, that is,
 * in PostgreSQL (CONTEXT §1: never persist a token in plain text).
 */
final class DiscardingAuthorizedClientRepository implements OAuth2AuthorizedClientRepository {

  @Override
  @SuppressWarnings("unchecked")
  public <T extends OAuth2AuthorizedClient> T loadAuthorizedClient(String clientRegistrationId,
      Authentication principal, HttpServletRequest request) {
    return null;
  }

  @Override
  public void saveAuthorizedClient(OAuth2AuthorizedClient authorizedClient, Authentication principal,
      HttpServletRequest request, HttpServletResponse response) {
    // Discarded on purpose.
  }

  @Override
  public void removeAuthorizedClient(String clientRegistrationId, Authentication principal,
      HttpServletRequest request, HttpServletResponse response) {
    // Nothing stored.
  }
}
