package com.mnd.iam.domain.sso.service;

import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.common.logging.SeverityMarkers;
import com.mnd.iam.domain.sso.dto.SigningKeyState;
import com.mnd.iam.domain.sso.dto.SigningKeyView;
import com.mnd.iam.domain.sso.model.SigningKey;
import com.mnd.iam.domain.sso.repository.SigningKeyRepository;
import com.mnd.iam.domain.sso.service.SigningKeyEncryptor.DecryptionException;
import com.mnd.iam.domain.sso.service.SigningKeyEncryptor.Failure;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Stored, encrypted, rotating RS256 signing keys (E03-T02, ADR-001 D16).
 *
 * <p>Lifecycle (OD2-A): {@code next} (published, never signs) → {@code active} (the only signing
 * key) → {@code retired} (published until {@code expiresAt}) → {@code expired} (private key
 * deleted); {@code revoked} at any time by an operator. Two partial unique indexes keep one active
 * and at most one next key, so a concurrent change in another instance fails rather than doubling.
 *
 * <p>At startup (OD4-A): an empty table gets one active key; otherwise nothing is generated. If no
 * usable active key remains, the service still starts and JWKS serves the stored public keys;
 * issuance is blocked with a rate-limited {@code ALERT}. {@code IAM_SIGNING_KEY_RECOVER=generate}
 * replaces an unusable active key.
 *
 * <p>Each instance keeps the keys in memory and reloads them every {@link
 * SigningKeySettings#cacheRefresh()} and right after a change of its own (OD3-A). A promotion is
 * safe across instances, because the promoted key has been published for the publish-ahead period
 * and the retired key stays published.
 *
 * <p>Never logged: private keys, ciphertext, or the key-encryption key. Key ids are public.
 */
public class SigningKeyService implements SigningKeyContract, SigningKeyRing, SmartInitializingSingleton {

  /** The one value {@code iam.sso.signing-keys.recover} accepts. */
  public static final String RECOVER_GENERATE = "generate";
  static final String MISSING = "missing";
  static final int RSA_BITS = 2048;

  private static final Logger log = LoggerFactory.getLogger(SigningKeyService.class);
  private static final Logger audit = AuditLoggers.get("sso", "signing_key");
  private static final EnumSet<SigningKeyState> LIVE =
      EnumSet.of(SigningKeyState.NEXT, SigningKeyState.ACTIVE, SigningKeyState.RETIRED);

  /** A public key and, for retired keys, when it leaves JWKS. */
  private record PublishedKey(RSAKey jwk, Instant expiresAt) {}

  /** What one reload found: the signing key, or why there is none. */
  private record Snapshot(RSAKey active, String unavailableReason, String unavailableKid,
      List<PublishedKey> published, Instant loadedAt) {}

  private final SigningKeyRepository keys;
  private final SigningKeyEncryptor encryptor;
  private final SigningKeySettings settings;
  private final TransactionTemplate transactions;
  private final Clock clock;
  private final boolean recover;
  private final AlertThrottle alerts;
  private final Object reloadLock = new Object();
  private volatile Snapshot snapshot;

  /**
   * @param recover {@code iam.sso.signing-keys.recover}: blank, or {@value #RECOVER_GENERATE}
   * @throws IllegalStateException when {@code recover} has another value ({@code CRITICAL})
   */
  public SigningKeyService(SigningKeyRepository keys, SigningKeyEncryptor encryptor, SigningKeySettings settings,
      TransactionTemplate transactions, Clock clock, String recover) {
    this.keys = keys;
    this.encryptor = encryptor;
    this.settings = settings;
    this.transactions = transactions;
    this.clock = clock;
    this.recover = verifyRecover(recover);
    this.alerts = new AlertThrottle(settings.alertInterval());
  }

  @Override
  public void afterSingletonsInstantiated() {
    initialize();
  }

  /** Startup: bootstrap an empty table, apply a requested recovery, run maintenance once, load. */
  public void initialize() {
    log.debug("sso.signing_keys.initialize.start recover={}", recover);
    bootstrapIfEmpty();
    if (recover) {
      recoverUnusableActiveKey();
    }
    runMaintenance();
    Snapshot loaded = load();
    if (loaded.active() != null) {
      log.info("sso.signing_keys.loaded active={} published={}", loaded.active().getKeyID(), loaded.published().size());
    }
  }

  // ---------------------------------------------------------------------------------------------
  // SigningKeyRing

  @Override
  public JWKSet publishedKeys() {
    Snapshot current = current();
    Instant now = clock.instant();
    List<JWK> jwks = current.published().stream()
        .filter(key -> key.expiresAt() == null || now.isBefore(key.expiresAt()))
        .map(key -> (JWK) key.jwk())
        .toList();
    log.debug("sso.signing_keys.published count={}", jwks.size());
    return new JWKSet(jwks);
  }

  @Override
  public RSAKey activeKey() {
    Snapshot current = current();
    if (current.active() != null) {
      return current.active();
    }
    alertUnavailable(current, "issuanceBlocked");
    throw new SigningKeyUnavailableException(current.unavailableReason());
  }

  // ---------------------------------------------------------------------------------------------
  // SigningKeyContract

  @Override
  public List<SigningKeyView> listPublished() {
    Instant now = clock.instant();
    List<SigningKeyView> views = keys.findAllByStateInOrderByCreatedAtDesc(LIVE).stream()
        .filter(key -> key.getExpiresAt() == null || now.isBefore(key.getExpiresAt()))
        .map(SigningKey::toView)
        .toList();
    log.info("sso.signing_keys.listed count={}", views.size());
    return views;
  }

  @Override
  public SigningKeyView rotateNow(String actorId, String reason, boolean immediate) {
    String actor = LogSafe.id(actorId);
    String why = LogSafe.id(reason);
    log.debug("sso.signing_key.rotate.start actor={} immediate={}", actor, immediate);
    List<Runnable> events = new ArrayList<>();
    SigningKeyView result = transactions.execute(status -> {
      Instant now = clock.instant();
      Optional<SigningKey> active = keys.findByState(SigningKeyState.ACTIVE).flatMap(key -> keys.lockByKid(key.getKid()));
      Optional<SigningKey> next = keys.findByState(SigningKeyState.NEXT);
      String previous = active.map(SigningKey::getKid).orElse(null);
      events.add(() -> audit.info("sso.signing_key.rotation_requested kid={} actor={} reason=\"{}\" immediate={}",
          previous, actor, why, immediate));
      if (active.isPresent() && !immediate) {
        active.get().requestRotation(now.plus(settings.publishAhead()));
        keys.saveAndFlush(active.get());
        SigningKey upcoming = next.orElseGet(() -> createNext(now, "rotateNow", events));
        return upcoming.toView();
      }
      // Immediate, or nothing signs at all: the next key (or a new one) signs from now on.
      active.ifPresent(key -> retire(key, now, "rotateNow", events));
      return promoteOrGenerate(next, now, "rotateNow", events).toView();
    });
    events.forEach(Runnable::run);
    reload();
    log.info("sso.signing_key.rotate.done actor={} immediate={} kid={}", actor, immediate, result.kid());
    return result;
  }

  @Override
  public SigningKeyView revoke(String kid, String actorId, String reason) {
    String shownKid = LogSafe.id(kid);
    String actor = LogSafe.id(actorId);
    String why = LogSafe.id(reason);
    log.debug("sso.signing_key.revoke.start kid={} actor={}", shownKid, actor);
    List<Runnable> events = new ArrayList<>();
    boolean[] activeRevoked = {false};
    SigningKeyView result = transactions.execute(status -> {
      Instant now = clock.instant();
      SigningKey key = keys.lockByKid(kid == null ? "" : kid).orElse(null);
      if (key == null) {
        return null;
      }
      if (key.getState() == SigningKeyState.REVOKED || key.getState() == SigningKeyState.EXPIRED) {
        events.add(() -> log.info("sso.signing_key.revoke.unchanged kid={} state={}", shownKid, key.getState().code()));
        return key.toView();
      }
      activeRevoked[0] = key.getState() == SigningKeyState.ACTIVE;
      String previousState = key.getState().code();
      key.revoke(now);
      keys.saveAndFlush(key);
      events.add(() -> audit.info("sso.signing_key.revoked kid={} previousState={} actor={} reason=\"{}\"",
          shownKid, previousState, actor, why));
      if (activeRevoked[0]) {
        Optional<SigningKey> next = keys.findByState(SigningKeyState.NEXT);
        SigningKey replacement = promoteOrGenerate(next, now, "activeRevoked", events);
        events.add(() -> log.error(SeverityMarkers.ALERT,
            "sso.signing_key.active_revoked kid={} replacement={} effect=tokensSignedByItNoLongerVerify "
                + "action=confirmClientsSignInAgain", shownKid, replacement.getKid()));
      }
      return key.toView();
    });
    if (result == null) {
      log.info("sso.signing_key.revoke.not_found kid={}", shownKid);
      throw new ResourceNotFoundException("Signing key not found");
    }
    events.forEach(Runnable::run);
    reload();
    return result;
  }

  // ---------------------------------------------------------------------------------------------
  // Maintenance (OD3-A)

  /**
   * One maintenance run: pre-publish the next key when rotation is near, promote it when due,
   * promote the next key if the active one is missing, and expire retired keys. Claims the active
   * row with {@code FOR UPDATE SKIP LOCKED}, so a second instance skips the run.
   *
   * @return the number of keys changed
   */
  public int runMaintenance() {
    log.debug("sso.signing_keys.maintenance.start");
    List<Runnable> events = new ArrayList<>();
    Integer changes;
    try {
      changes = transactions.execute(status -> maintain(clock.instant(), events));
    } catch (DataIntegrityViolationException e) {
      // Another instance changed the keys at the same moment; its change stands.
      log.info("sso.signing_keys.maintenance.conflict reason=concurrentChange");
      reload();
      return 0;
    }
    events.forEach(Runnable::run);
    if (changes == null || changes == 0) {
      log.debug("sso.signing_keys.maintenance.done changes=0");
      return 0;
    }
    reload();
    log.info("sso.signing_keys.maintenance.done changes={}", changes);
    return changes;
  }

  private int maintain(Instant now, List<Runnable> events) {
    int changes = 0;
    Optional<SigningKey> claimed = keys.claimActive();
    if (claimed.isEmpty() && keys.findByState(SigningKeyState.ACTIVE).isPresent()) {
      events.add(() -> log.debug("sso.signing_keys.maintenance.skipped reason=claimedByAnotherInstance"));
      return 0;
    }
    Optional<SigningKey> next = keys.findByState(SigningKeyState.NEXT);
    if (claimed.isEmpty()) {
      // No active key: a usable next key takes over (nothing is generated, OD4-A).
      if (next.isPresent() && usable(next.get())) {
        activate(next.get(), now, "activeMissing", events);
        changes++;
      }
    } else {
      SigningKey active = claimed.get();
      Instant due = active.getRotationDueAt();
      if (next.isEmpty()) {
        if (!now.isBefore(due.minus(settings.publishAhead()))) {
          createNext(now, "rotationDue", events);
          changes++;
        }
      } else if (!now.isBefore(due) && !now.isBefore(next.get().getPublishedAt().plus(settings.publishAhead()))) {
        if (usable(next.get())) {
          retire(active, now, "rotationDue", events);
          activate(next.get(), now, "rotationDue", events);
          changes++;
        } else {
          String nextKid = next.get().getKid();
          events.add(() -> alert("next:" + nextKid, "sso.signing_key.unavailable reason=nextUnusable kid={} "
              + "effect=rotationBlocked action=revokeNextKeyOrFixKeyEncryptionKey", nextKid));
        }
      }
    }
    for (SigningKey retired : keys.findAllByStateAndExpiresAtLessThanEqual(SigningKeyState.RETIRED, now)) {
      retired.expire();
      keys.saveAndFlush(retired);
      String kid = retired.getKid();
      events.add(() -> audit.info("sso.signing_key.expired kid={}", kid));
      changes++;
    }
    return changes;
  }

  // ---------------------------------------------------------------------------------------------
  // Startup

  private void bootstrapIfEmpty() {
    List<Runnable> events = new ArrayList<>();
    try {
      transactions.executeWithoutResult(status -> {
        if (keys.count() > 0) {
          return;
        }
        Instant now = clock.instant();
        activate(createNext(now, "bootstrap", events), now, "bootstrap", events);
      });
    } catch (DataIntegrityViolationException e) {
      log.info("sso.signing_keys.bootstrap.skipped reason=concurrentBootstrap");
      return;
    }
    events.forEach(Runnable::run);
  }

  private void recoverUnusableActiveKey() {
    List<Runnable> events = new ArrayList<>();
    transactions.executeWithoutResult(status -> {
      Instant now = clock.instant();
      Optional<SigningKey> active = keys.findByState(SigningKeyState.ACTIVE).flatMap(key -> keys.lockByKid(key.getKid()));
      if (active.isPresent() && usable(active.get())) {
        events.add(() -> log.info("sso.signing_keys.recover.ignored reason=activeKeyUsable kid={}",
            active.get().getKid()));
        return;
      }
      String previous = active.map(SigningKey::getKid).orElse(null);
      // The unusable key stays published until it expires, so tokens it signed keep verifying.
      active.ifPresent(key -> retire(key, now, "recover", events));
      SigningKey replacement = promoteOrGenerate(keys.findByState(SigningKeyState.NEXT), now, "recover", events);
      events.add(() -> audit.info("sso.signing_key.recovered kid={} previous={} action=unsetIamSigningKeyRecover",
          replacement.getKid(), previous));
    });
    events.forEach(Runnable::run);
  }

  private static boolean verifyRecover(String value) {
    if (value == null || value.isBlank()) {
      return false;
    }
    if (RECOVER_GENERATE.equals(value.strip())) {
      return true;
    }
    log.error("sso.startup.problem detail=\"IAM_SIGNING_KEY_RECOVER (iam.sso.signing-keys.recover) must be empty or "
        + "'generate'\"");
    log.error(SeverityMarkers.CRITICAL, "sso.startup.failed problems=1 reason=invalidSigningKeyRecover "
        + "action=fixAndRestart");
    throw new IllegalStateException("iam.sso.signing-keys.recover must be empty or 'generate'");
  }

  // ---------------------------------------------------------------------------------------------
  // Lifecycle steps (inside a transaction; log lines run after commit)

  private SigningKey createNext(Instant now, String cause, List<Runnable> events) {
    SigningKey key = generate(now);
    keys.saveAndFlush(key);
    String kid = key.getKid();
    events.add(() -> audit.info("sso.signing_key.created kid={} algorithm={} bits={} cause={}",
        kid, SigningKey.RS256, RSA_BITS, cause));
    return key;
  }

  private SigningKey activate(SigningKey key, Instant now, String cause, List<Runnable> events) {
    boolean prePublished = now.isAfter(key.getPublishedAt());
    key.activate(now, now.plus(settings.rotationInterval()));
    keys.saveAndFlush(key);
    String kid = key.getKid();
    Instant due = key.getRotationDueAt();
    events.add(() -> audit.info("sso.signing_key.activated kid={} cause={} prePublished={} rotationDueAt={}",
        kid, cause, prePublished, due));
    return key;
  }

  private void retire(SigningKey key, Instant now, String cause, List<Runnable> events) {
    Instant expiresAt = now.plus(settings.retiredRetention());
    key.retire(now, expiresAt);
    // Flushed before another key becomes active: the one-active index is checked per statement.
    keys.saveAndFlush(key);
    String kid = key.getKid();
    events.add(() -> audit.info("sso.signing_key.retired kid={} cause={} publishedUntil={}", kid, cause, expiresAt));
  }

  /**
   * Activates the next key if it is usable, else a new key. An unusable next key can never sign
   * under this KEK, so it is revoked first to free the one-next index.
   */
  private SigningKey promoteOrGenerate(Optional<SigningKey> next, Instant now, String cause, List<Runnable> events) {
    if (next.isPresent() && usable(next.get())) {
      return activate(next.get(), now, cause, events);
    }
    next.ifPresent(unusable -> {
      unusable.revoke(now);
      keys.saveAndFlush(unusable);
      String kid = unusable.getKid();
      events.add(() -> audit.info("sso.signing_key.revoked kid={} previousState=next actor=system reason=\"unusable\"",
          kid));
    });
    return activate(createNext(now, cause, events), now, cause, events);
  }

  private SigningKey generate(Instant now) {
    KeyPair pair;
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
      generator.initialize(new RSAKeyGenParameterSpec(RSA_BITS, RSAKeyGenParameterSpec.F4));
      pair = generator.generateKeyPair();
    } catch (GeneralSecurityException e) {
      log.error(SeverityMarkers.CRITICAL, "sso.signing_key.generate.failed reason={}", e.getClass().getSimpleName());
      throw new IllegalStateException("RSA key generation is not available", e);
    }
    RSAKey publicJwk;
    try {
      RSAKey unnamed = new RSAKey.Builder((RSAPublicKey) pair.getPublic())
          .keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256).build();
      // kid: RFC 7638 SHA-256 thumbprint (OD5-A).
      publicJwk = new RSAKey.Builder(unnamed).keyID(unnamed.computeThumbprint("SHA-256").toString()).build();
    } catch (JOSEException e) {
      log.error(SeverityMarkers.CRITICAL, "sso.signing_key.generate.failed reason={}", e.getClass().getSimpleName());
      throw new IllegalStateException("JWK thumbprint is not available", e);
    }
    byte[] pkcs8 = pair.getPrivate().getEncoded();
    try {
      byte[] ciphertext = encryptor.encrypt(publicJwk.getKeyID(), SigningKey.RS256, pkcs8);
      return SigningKey.next(publicJwk.getKeyID(), publicJwk.toJSONString(), ciphertext, encryptor.fingerprint(), now);
    } finally {
      Arrays.fill(pkcs8, (byte) 0);
    }
  }

  private boolean usable(SigningKey key) {
    try {
      decrypt(key);
      return true;
    } catch (DecryptionException e) {
      return false;
    }
  }

  /** The key with its private part; checks the private key belongs to the stored public key. */
  private RSAKey decrypt(SigningKey key) throws DecryptionException {
    RSAKey publicJwk = parsePublic(key).orElseThrow(() -> new DecryptionException(Failure.UNDECRYPTABLE));
    byte[] pkcs8 = encryptor.decrypt(key.getKid(), key.getAlgorithm(), key.getKekFingerprint(),
        key.getPrivateKeyCiphertext());
    try {
      PrivateKey privateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
      if (!(privateKey instanceof RSAPrivateCrtKey crt)
          || !crt.getModulus().equals(publicJwk.getModulus().decodeToBigInteger())) {
        throw new DecryptionException(Failure.UNDECRYPTABLE);
      }
      return new RSAKey.Builder(publicJwk).privateKey((RSAPrivateKey) privateKey).build();
    } catch (GeneralSecurityException e) {
      throw new DecryptionException(Failure.UNDECRYPTABLE);
    } finally {
      Arrays.fill(pkcs8, (byte) 0);
    }
  }

  private static Optional<RSAKey> parsePublic(SigningKey key) {
    try {
      RSAKey jwk = RSAKey.parse(key.getPublicJwk());
      return jwk.isPrivate() || !key.getKid().equals(jwk.getKeyID()) ? Optional.empty() : Optional.of(jwk);
    } catch (ParseException e) {
      return Optional.empty();
    }
  }

  // ---------------------------------------------------------------------------------------------
  // In-memory keys

  private Snapshot current() {
    Snapshot current = snapshot;
    if (current == null || !clock.instant().isBefore(current.loadedAt().plus(settings.cacheRefresh()))) {
      current = refresh(current);
    }
    return current;
  }

  private Snapshot refresh(Snapshot stale) {
    try {
      return load();
    } catch (DataAccessException e) {
      if (stale == null) {
        throw e;
      }
      // Degraded dependency: keep serving the last keys and try again on the next request.
      log.warn("sso.signing_keys.reload.failed reason={} effect=servingCachedKeys", e.getClass().getSimpleName());
      return stale;
    }
  }

  /** Reloads the keys from the database; logs {@code ALERT} when no usable active key exists. */
  public void reload() {
    load();
  }

  private Snapshot load() {
    synchronized (reloadLock) {
      Instant now = clock.instant();
      List<SigningKey> rows = keys.findAllByStateInOrderByCreatedAtDesc(LIVE);
      List<PublishedKey> published = new ArrayList<>();
      RSAKey active = null;
      String reason = MISSING;
      String reasonKid = null;
      for (SigningKey row : rows) {
        Optional<RSAKey> publicJwk = parsePublic(row);
        if (publicJwk.isEmpty()) {
          // A damaged row is never published; if it is the active key, issuance is blocked below.
          alert("public:" + row.getKid(), "sso.signing_key.unavailable reason=undecryptable kid={} state={} "
              + "effect=notPublished", row.getKid(), row.getState().code());
        } else {
          published.add(new PublishedKey(publicJwk.get(),
              row.getState() == SigningKeyState.RETIRED ? row.getExpiresAt() : null));
        }
        if (row.getState() == SigningKeyState.ACTIVE) {
          reasonKid = row.getKid();
          try {
            active = decrypt(row);
          } catch (DecryptionException e) {
            reason = e.failure().reason();
          }
        }
      }
      Snapshot previous = snapshot;
      Snapshot loaded = new Snapshot(active, active == null ? reason : null, active == null ? reasonKid : null,
          List.copyOf(published), now);
      snapshot = loaded;
      log.debug("sso.signing_keys.reloaded published={} active={}", published.size(), active != null);
      if (active == null) {
        alertUnavailable(loaded, "issuanceBlocked");
      } else if (previous != null && previous.active() == null) {
        alerts.reset();
        log.info(SeverityMarkers.NOTICE, "sso.signing_key.available kid={} effect=issuanceRestored", active.getKeyID());
      }
      return loaded;
    }
  }

  private void alertUnavailable(Snapshot current, String effect) {
    String reason = current.unavailableReason();
    String action = switch (reason) {
      case MISSING -> "setIamSigningKeyRecoverToGenerate";
      case "keyEncryptionKeyMismatch" -> "restoreTheKeyEncryptionKeyOrRecover";
      default -> "recoverWithIamSigningKeyRecover";
    };
    alert("active:" + reason, "sso.signing_key.unavailable reason={} kid={} effect={} action={}",
        reason, current.unavailableKid(), effect, action);
  }

  /** An {@code ALERT}, at most once per alert interval and key, with the count of suppressed lines. */
  private void alert(String throttleKey, String message, Object... args) {
    OptionalLong admitted = alerts.admit(throttleKey, clock.instant());
    if (admitted.isEmpty()) {
      log.debug("sso.signing_key.alert.suppressed key={}", throttleKey);
      return;
    }
    Object[] withCount = Arrays.copyOf(args, args.length + 1);
    withCount[args.length] = admitted.getAsLong();
    log.error(SeverityMarkers.ALERT, message + " suppressed={}", withCount);
  }
}
