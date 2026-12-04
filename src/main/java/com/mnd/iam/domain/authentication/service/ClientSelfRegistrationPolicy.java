package com.mnd.iam.domain.authentication.service;

/**
 * Port: whether a registered client lets an unknown person create an account at first sign-in (user decision
 * 2026-12-04 (cutover Q2): buyer clients yes, admin and system clients invitation or provisioning only). The master
 * switch {@code iam.self-registration.enabled} still applies on top; both must allow. Implemented by the {@code sso}
 * domain, which owns the client registry.
 */
public interface ClientSelfRegistrationPolicy {

  /**
   * @param clientId the OAuth2 client the sign-in belongs to; {@code null} or blank when it is not known
   * @return {@code true} only for a registered client whose self-registration setting is on; an unknown client, a
   *     client without the setting, and no client all answer {@code false}
   */
  boolean allows(String clientId);
}
