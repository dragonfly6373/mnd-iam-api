package com.mnd.iam.domain.sso.repository;

import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.common.logging.SeverityMarkers;
import com.mnd.iam.domain.sso.service.ClientPolicy;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/**
 * Registered clients with salted client-secret digests only (E03-T01 OD4-A, CONTEXT §1).
 *
 * <ul>
 *   <li>Save: a secret without a <code>{id}</code> prefix is a raw secret and is encoded with
 *       bcrypt; a <code>{bcrypt}</code> value is kept; any other prefix (such as
 *       <code>{noop}</code>) is refused. Each save is a {@code NOTICE} audit event on
 *       {@code audit.sso.client} with the client id only.
 *   <li>Load: a stored secret that is not a <code>{bcrypt}</code> digest is inconsistent data. The
 *       client is not returned, so its authentication fails closed, and the event is {@code
 *       CRITICAL}.
 * </ul>
 *
 * <p>Neither the raw secret nor the digest is ever logged.
 */
public final class DigestingRegisteredClientRepository implements RegisteredClientRepository {

  static final String DIGEST_PREFIX = "{bcrypt}";

  private static final Logger log = LoggerFactory.getLogger(DigestingRegisteredClientRepository.class);
  private static final Logger audit = AuditLoggers.get("sso", "client");

  private final RegisteredClientRepository delegate;
  private final PasswordEncoder encoder;
  private final @Nullable ClientPolicy policy;

  /**
   * @param encoder a delegating encoder whose default produces <code>{bcrypt}</code> values
   */
  public DigestingRegisteredClientRepository(RegisteredClientRepository delegate, PasswordEncoder encoder) {
    this(delegate, encoder, null);
  }

  /**
   * @param policy the rules every saved client must meet (E03-T04); null applies none
   */
  public DigestingRegisteredClientRepository(RegisteredClientRepository delegate, PasswordEncoder encoder,
      @Nullable ClientPolicy policy) {
    this.delegate = delegate;
    this.encoder = encoder;
    this.policy = policy;
  }

  @Override
  public void save(RegisteredClient client) {
    log.debug("sso.client.save.start clientId={}", LogSafe.id(client.getClientId()));
    if (policy != null) {
      List<String> violations = policy.violations(client);
      if (!violations.isEmpty()) {
        log.warn("sso.client.save.rejected clientId={} reason=policyViolation problems={}",
            LogSafe.id(client.getClientId()), violations.size());
        throw new IllegalArgumentException("client registration refused: " + String.join("; ", violations));
      }
    }
    String secret = client.getClientSecret();
    RegisteredClient stored = client;
    String secretState = "none";
    if (secret != null) {
      if (secret.startsWith(DIGEST_PREFIX)) {
        secretState = "digest";
      } else if (secret.startsWith("{")) {
        log.warn("sso.client.save.rejected clientId={} reason=secretNotDigested",
            LogSafe.id(client.getClientId()));
        throw new IllegalArgumentException(
            "client secret must be raw or a " + DIGEST_PREFIX + " digest, not another encoding");
      } else {
        String encoded = encoder.encode(secret);
        if (encoded == null || !encoded.startsWith(DIGEST_PREFIX)) {
          log.error("sso.client.save.failed clientId={} reason=encoderNotBcrypt", LogSafe.id(client.getClientId()));
          throw new IllegalStateException("password encoder does not produce " + DIGEST_PREFIX + " digests");
        }
        stored = RegisteredClient.from(client).clientSecret(encoded).build();
        secretState = "digested";
      }
    }
    delegate.save(stored);
    audit.info("sso.client.saved clientId={} registeredClientId={} secret={}",
        LogSafe.id(stored.getClientId()), LogSafe.id(stored.getId()), secretState);
  }

  @Override
  public @Nullable RegisteredClient findById(String id) {
    return checked(delegate.findById(id), "id");
  }

  @Override
  public @Nullable RegisteredClient findByClientId(String clientId) {
    return checked(delegate.findByClientId(clientId), "clientId");
  }

  private @Nullable RegisteredClient checked(@Nullable RegisteredClient client, String lookup) {
    if (client == null) {
      log.debug("sso.client.not_found by={}", lookup);
      return null;
    }
    String secret = client.getClientSecret();
    if (secret != null && !secret.startsWith(DIGEST_PREFIX)) {
      // A plain or weakly encoded secret at rest: refuse the client and ask an operator to rotate it.
      log.error(SeverityMarkers.CRITICAL,
          "sso.client.secret_not_digested clientId={} registeredClientId={} action=rotateSecret",
          LogSafe.id(client.getClientId()), LogSafe.id(client.getId()));
      return null;
    }
    log.debug("sso.client.found by={} clientId={}", lookup, LogSafe.id(client.getClientId()));
    return client;
  }
}
