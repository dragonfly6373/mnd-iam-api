package com.mnd.iam.domain.apikey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.apikey.dto.ApiKeyType;
import com.mnd.iam.domain.apikey.dto.ApiKeyView;
import com.mnd.iam.domain.apikey.dto.CreatedApiKey;
import com.mnd.iam.domain.apikey.service.ApiKeyContract;
import com.mnd.iam.domain.apikey.service.StoreApiKeyContract;
import com.mnd.iam.domain.rbac.service.StoreRoleProvisioningContract;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** E05-T03: publishable keys managed by {@code store.api_keys.manage} with a step-up proof. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(properties = "spring.datasource.hikari.maximum-pool-size=6")
@Import(PostgresTestConfiguration.class)
class StoreApiKeyPostgresTest {

  private static final String AUDIT = "audit.apikey.key";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired StoreApiKeyContract storeKeys;
  @Autowired ApiKeyContract keys;
  @Autowired StoreRoleProvisioningContract provisioning;
  @Autowired JdbcTemplate jdbc;

  private String identity() {
    String id = "ident_" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_identity (id) VALUES (?)", id);
    return id;
  }

  private String newStoreWithOwner(String owner) {
    String store = "store_" + UUID.randomUUID();
    provisioning.provisionDefaultRoles(store, owner, OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1));
    return store;
  }

  /** Seeds a valid TOTP proof row for the identity and store (the TOTP code window allows too few real proofs per test). */
  private final class Prover {
    private final String id;

    Prover(String id) {
      this.id = id;
    }

    String proof(String storeId) {
      byte[] bytes = new byte[32];
      new java.security.SecureRandom().nextBytes(bytes);
      String token = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
      String hash = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(sha256(token));
      jdbc.update("INSERT INTO auth_step_up_proof (id, auth_identity_id, action, target_ref, proof_hash, method, expires_at) "
          + "VALUES (?, ?, 'STORE_SETTINGS_CHANGE', ?, ?, 'TOTP', now() + interval '5 minutes')",
          UUID.randomUUID().toString(), id, StoreApiKeyContract.stepUpTarget(storeId), hash);
      return token;
    }

    private static byte[] sha256(String value) {
      try {
        return java.security.MessageDigest.getInstance("SHA-256").digest(value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
      } catch (java.security.NoSuchAlgorithmException e) {
        throw new IllegalStateException(e);
      }
    }
  }

  @Test
  void anOwnerCreatesListsAndRevokesPublishableKeysWithAProofEachTime() {
    String owner = identity();
    String store = newStoreWithOwner(owner);
    Prover prover = new Prover(owner);

    String proof = prover.proof(store);
    CreatedApiKey created = storeKeys.createPublishable(owner, store, "Storefront", proof);

    assertThat(created.type()).isEqualTo(ApiKeyType.PUBLISHABLE);
    assertThat(created.credential()).startsWith("pk_" + created.id() + "_");
    assertThat(keys.isActivePublishableKey(created.id())).isTrue();
    logs.assertLogged(Severity.NOTICE, AUDIT, "store_key.created key=" + created.id());
    logs.assertNotContains(created.credential(), proof);
    assertThat(storeKeys.listPublishable(owner, store)).extracting(ApiKeyView::id).contains(created.id());

    // The proof is single use.
    assertThatThrownBy(() -> storeKeys.createPublishable(owner, store, "Again", proof)).isInstanceOf(ForbiddenException.class);

    ApiKeyView revoked = storeKeys.revokePublishable(owner, store, created.id(), prover.proof(store));
    assertThat(revoked.id()).isEqualTo(created.id());
    assertThat(keys.isActivePublishableKey(created.id())).isFalse();
    logs.assertLogged(Severity.NOTICE, AUDIT, "store_key.revoked key=" + created.id());
  }

  @Test
  void withoutThePermissionOrAProofNothingIsCreated() {
    String owner = identity();
    String store = newStoreWithOwner(owner);
    Prover prover = new Prover(owner);
    String outsider = identity();
    Prover outsiderProver = new Prover(outsider);
    int before = jdbc.queryForObject("SELECT count(*) FROM api_key", Integer.class);

    // A person with no role in the store is refused, even with a valid proof for that store.
    String outsiderProof = outsiderProver.proof(store);
    assertThatThrownBy(() -> storeKeys.createPublishable(outsider, store, "X", outsiderProof)).isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> storeKeys.listPublishable(outsider, store)).isInstanceOf(ForbiddenException.class);
    // The owner of another store has no permission in this one.
    String otherOwner = identity();
    newStoreWithOwner(otherOwner);
    assertThatThrownBy(() -> storeKeys.listPublishable(otherOwner, store)).isInstanceOf(ForbiddenException.class);
    // No proof, a bad proof, and a proof for another store are refused.
    assertThatThrownBy(() -> storeKeys.createPublishable(owner, store, "X", null)).isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> storeKeys.createPublishable(owner, store, "X", "not-a-proof")).isInstanceOf(ForbiddenException.class);
    String otherStore = newStoreWithOwner(owner);
    String wrongTarget = prover.proof(otherStore);
    assertThatThrownBy(() -> storeKeys.createPublishable(owner, store, "X", wrongTarget)).isInstanceOf(ForbiddenException.class);

    assertThat(jdbc.queryForObject("SELECT count(*) FROM api_key", Integer.class)).isEqualTo(before);
  }

  @Test
  void aBadTitleKeepsTheProofUsable() {
    String owner = identity();
    String store = newStoreWithOwner(owner);
    Prover prover = new Prover(owner);
    String proof = prover.proof(store);

    assertThatThrownBy(() -> storeKeys.createPublishable(owner, store, " ", proof))
        .isInstanceOf(com.mnd.iam.common.exception.BadRequestException.class);

    assertThat(storeKeys.createPublishable(owner, store, "Fine", proof).title()).isEqualTo("Fine");
  }

  @Test
  void aStorePermissionNeverReachesASecretKeyOrAnotherPersonsKey() {
    String owner = identity();
    String store = newStoreWithOwner(owner);
    Prover prover = new Prover(owner);
    CreatedApiKey secret = keys.create(owner, "Operator", ApiKeyType.SECRET);
    String other = identity();
    CreatedApiKey foreign = keys.create(other, "Foreign", ApiKeyType.PUBLISHABLE);

    assertThat(storeKeys.listPublishable(owner, store)).extracting(ApiKeyView::id).doesNotContain(secret.id());
    assertThatThrownBy(() -> storeKeys.revokePublishable(owner, store, secret.id(), prover.proof(store)))
        .isInstanceOf(ResourceNotFoundException.class);
    assertThatThrownBy(() -> storeKeys.revokePublishable(owner, store, foreign.id(), prover.proof(store)))
        .isInstanceOf(ResourceNotFoundException.class);
    assertThat(keys.authenticate(secret.credential())).isPresent();
    assertThat(keys.isActivePublishableKey(foreign.id())).isTrue();
  }
}
