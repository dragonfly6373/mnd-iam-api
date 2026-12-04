package com.mnd.iam.domain.sso.service;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.authentication.service.ClientSelfRegistrationPolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;

/**
 * Reads the per-client self-registration setting ({@link BrowserClientContract#SELF_REGISTRATION_SETTING}). The default is
 * {@code false}: a client created without the setting never lets an unknown person register. Logging: {@code DEBUG} only
 * (the sign-in service logs the refusal at {@code WARNING}).
 */
@Service
class ClientSelfRegistrationService implements ClientSelfRegistrationPolicy {

  private static final Logger log = LoggerFactory.getLogger(ClientSelfRegistrationService.class);

  private final RegisteredClientRepository clients;

  ClientSelfRegistrationService(RegisteredClientRepository clients) {
    this.clients = clients;
  }

  @Override
  public boolean allows(String clientId) {
    if (clientId == null || clientId.isBlank()) {
      return false;
    }
    RegisteredClient client = clients.findByClientId(clientId);
    boolean allowed = client != null
        && Boolean.TRUE.equals(client.getClientSettings().getSetting(BrowserClientContract.SELF_REGISTRATION_SETTING));
    log.debug("sso.client.selfRegistration clientId={} allowed={}", LogSafe.id(clientId), allowed);
    return allowed;
  }
}
