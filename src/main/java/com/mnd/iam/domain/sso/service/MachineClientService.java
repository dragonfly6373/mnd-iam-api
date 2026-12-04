package com.mnd.iam.domain.sso.service;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.rbac.service.StoreDirectory;
import com.mnd.iam.domain.sso.dto.MachineClientCredentials;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;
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
 * {@link MachineClientContract}. A machine client is {@code client_credentials} only, authenticates with a secret
 * (HTTP Basic), has no redirect URI, and gets a 5-minute access token. Its kind and its store binding live in the
 * client settings ({@link MachineClientContract#KIND_SETTING}, {@link MachineClientContract#STORE_SETTING}), where a token request cannot change them. Every
 * registration and rotation is a {@code NOTICE} audit line without the secret; the client repository adds its own
 * {@code sso.client.saved} line and refuses any client that breaks {@link ClientPolicy}.
 */
@Service
class MachineClientService implements MachineClientContract {

  
  
  static final Duration ACCESS_TOKEN_TTL = Duration.ofMinutes(5);
  /** ADR-006 D5 (store-api ADR-068 D1): a Zalo Mini App session lives 15 minutes. */
  static final Duration MINI_APP_TOKEN_TTL = Duration.ofMinutes(15);
  static final Pattern CLIENT_ID = Pattern.compile("[a-z0-9][a-z0-9._-]{2,63}");
  static final Pattern SCOPE = Pattern.compile("[\\x21\\x23-\\x5B\\x5D-\\x7E]{1,100}");

  private static final Logger log = LoggerFactory.getLogger(MachineClientService.class);
  private static final Logger audit = AuditLoggers.get("sso", "machine_client");

  private final RegisteredClientRepository clients;
  private final StoreDirectory stores;
  private final SecureRandom random = new SecureRandom();

  MachineClientService(RegisteredClientRepository clients, StoreDirectory stores) {
    this.clients = clients;
    this.stores = stores;
  }

  @Override
  public MachineClientCredentials registerServiceClient(String actor, String clientId, Set<String> scopes) {
    log.debug("sso.machineClient.registerService.start clientId={}", LogSafe.id(clientId));
    requireClientId(clientId);
    Set<String> sortedScopes = requireScopes(scopes);
    String secret = newSecret();
    save(clientId, sortedScopes, secret, KIND_SERVICE, null);
    audit.info("sso.machineClient.registered kind=service clientId={} scopes={} actor={}", LogSafe.id(clientId),
        sortedScopes, LogSafe.id(actor));
    return new MachineClientCredentials(clientId, secret);
  }

  @Override
  public MachineClientCredentials registerPosClient(String actor, String clientId, String storeId) {
    log.debug("sso.machineClient.registerPos.start clientId={}", LogSafe.id(clientId));
    requireClientId(clientId);
    if (!stores.isActiveStore(storeId)) {
      log.info("sso.machineClient.rejected status=404 reason=storeNotActive");
      throw new ResourceNotFoundException("Store was not found");
    }
    String secret = newSecret();
    // The scope only says it is a terminal; the store comes from the binding, never from a request.
    save(clientId, Set.of("pos"), secret, KIND_POS, storeId);
    audit.info("sso.machineClient.registered kind=pos clientId={} store={} actor={}", LogSafe.id(clientId),
        LogSafe.id(storeId), LogSafe.id(actor));
    return new MachineClientCredentials(clientId, secret);
  }

  @Override
  public void registerMiniAppClient(String actor, String clientId) {
    log.debug("sso.machineClient.registerMiniApp.start clientId={}", LogSafe.id(clientId));
    requireClientId(clientId);
    if (clients.findByClientId(clientId) != null) {
      log.info("sso.machineClient.rejected status=409 reason=duplicateClientId");
      throw new ConflictException("A client with this id already exists");
    }
    clients.save(RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId(clientId)
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE)
        .clientSettings(ClientSettings.builder().requireAuthorizationConsent(false).setting(KIND_SETTING, KIND_MINI_APP)
            .setting(BrowserClientContract.SELF_REGISTRATION_SETTING, true).build())
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(MINI_APP_TOKEN_TTL).build())
        .build());
    audit.info("sso.machineClient.registered kind=mini_app clientId={} actor={}", LogSafe.id(clientId), LogSafe.id(actor));
  }

  @Override
  public MachineClientCredentials rotateSecret(String actor, String clientId) {
    log.debug("sso.machineClient.rotate.start clientId={}", LogSafe.id(clientId));
    RegisteredClient existing = clientId == null ? null : clients.findByClientId(clientId);
    String kind = existing == null ? null : existing.getClientSettings().getSetting(KIND_SETTING);
    if (kind == null || KIND_MINI_APP.equals(kind)) {
      // A Mini App client is public: it has no secret to rotate.
      log.info("sso.machineClient.rejected status=404 reason=notAMachineClient");
      throw new ResourceNotFoundException("Machine client was not found");
    }
    String secret = newSecret();
    clients.save(RegisteredClient.from(existing).clientSecret(secret).build());
    audit.info("sso.machineClient.secretRotated kind={} clientId={} actor={}", kind, LogSafe.id(clientId),
        LogSafe.id(actor));
    return new MachineClientCredentials(clientId, secret);
  }

  private void save(String clientId, Set<String> scopes, String secret, String kind, String storeId) {
    if (clients.findByClientId(clientId) != null) {
      log.info("sso.machineClient.rejected status=409 reason=duplicateClientId");
      throw new ConflictException("A client with this id already exists");
    }
    ClientSettings.Builder settings = ClientSettings.builder().requireAuthorizationConsent(false)
        .setting(KIND_SETTING, kind);
    if (storeId != null) {
      settings.setting(STORE_SETTING, storeId);
    }
    RegisteredClient.Builder client = RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId(clientId)
        .clientSecret(secret)
        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
        .clientSettings(settings.build())
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(ACCESS_TOKEN_TTL).build());
    scopes.forEach(client::scope);
    clients.save(client.build());
  }

  private static void requireClientId(String clientId) {
    if (clientId == null || !CLIENT_ID.matcher(clientId).matches()) {
      log.info("sso.machineClient.rejected status=400 reason=invalidClientId");
      throw new BadRequestException("clientId: must match " + CLIENT_ID.pattern());
    }
  }

  private static Set<String> requireScopes(Set<String> scopes) {
    if (scopes == null || scopes.isEmpty()
        || scopes.stream().anyMatch(scope -> scope == null || !SCOPE.matcher(scope).matches())) {
      log.info("sso.machineClient.rejected status=400 reason=invalidScopes");
      throw new BadRequestException("scopes: at least one valid scope is required");
    }
    return new TreeSet<>(scopes);
  }

  /** 32 random bytes, Base64url: 256 bits. */
  private String newSecret() {
    byte[] bytes = new byte[32];
    random.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }
}
