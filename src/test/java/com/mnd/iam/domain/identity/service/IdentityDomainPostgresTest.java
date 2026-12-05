package com.mnd.iam.domain.identity.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.dto.ProvisionedIdentity;
import com.mnd.iam.domain.identity.model.AccountHolder;
import com.mnd.iam.domain.identity.model.AuthIdentity;
import com.mnd.iam.domain.identity.model.ProviderIdentity;
import com.mnd.iam.domain.identity.model.User;
import com.mnd.iam.domain.identity.repository.AccountHolderRepository;
import com.mnd.iam.domain.identity.repository.AuthIdentityRepository;
import com.mnd.iam.domain.identity.repository.ProviderIdentityRepository;
import com.mnd.iam.domain.identity.repository.UserRepository;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** E01-T02: the identity domain on PostgreSQL 18, against the baseline schema. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class IdentityDomainPostgresTest {

  private static final String RESOLUTION = IdentityResolutionService.class.getName();
  private static final String AUDIT = "audit.identity.provisioning";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired IdentityResolutionContract identities;
  @Autowired UserLookupContract userLookup;
  @Autowired UserPreferenceContract preferences;
  @Autowired AuthIdentityRepository authIdentityRepository;
  @Autowired ProviderIdentityRepository providerIdentityRepository;
  @Autowired AccountHolderRepository accountHolderRepository;
  @Autowired UserRepository userRepository;
  @Autowired JdbcTemplate jdbc;

  private static String unique() {
    return UUID.randomUUID().toString();
  }

  private ProviderIdentity binding(String provider, String subject) {
    AuthIdentity identity = authIdentityRepository.saveAndFlush(new AuthIdentity(unique(), null));
    return providerIdentityRepository.saveAndFlush(new ProviderIdentity(unique(), provider, subject, identity));
  }

  private void softDelete(String table, String id) {
    jdbc.update("UPDATE " + table + " SET deleted_at = now() WHERE id = ?", id);
  }

  @Nested
  class VerifiedIdentityResolution {

    @Test
    void resolvesAnActiveBinding() {
      String subject = unique();
      ProviderIdentity binding = binding("google", subject);
      assertThat(identities.resolveVerifiedIdentity("google", subject)).hasValueSatisfying(found -> {
        assertThat(found.providerIdentityId()).isEqualTo(binding.getId());
        assertThat(found.authIdentityId()).isEqualTo(binding.getAuthIdentity().getId());
        assertThat(found.provider()).isEqualTo("google");
      });
      logs.assertLogged(Severity.INFO, RESOLUTION, "identity.verified.resolved provider=google found=true");
      logs.assertNotContains(subject);
    }

    @Test
    void ignoresDeletedBindingsDeletedIdentitiesOtherProvidersAndBlankInput() {
      String deletedBinding = unique();
      softDelete("provider_identity", binding("google", deletedBinding).getId());
      String deletedIdentity = unique();
      softDelete("auth_identity", binding("google", deletedIdentity).getAuthIdentity().getId());
      String other = unique();
      binding("apple", other);

      assertThat(identities.resolveVerifiedIdentity("google", deletedBinding)).isEmpty();
      assertThat(identities.resolveVerifiedIdentity("google", deletedIdentity)).isEmpty();
      assertThat(identities.resolveVerifiedIdentity("google", other)).isEmpty();
      assertThat(identities.resolveVerifiedIdentity(" ", other)).isEmpty();
      assertThat(identities.resolveVerifiedIdentity("apple", null)).isEmpty();
      logs.assertNothingAtOrAbove(Severity.WARNING, RESOLUTION);
    }
  }

  @Nested
  class AccountHolderResolution {

    @Test
    void resolvesOnlyActiveExactKeys() {
      String externalId = unique();
      AccountHolder holder = accountHolderRepository.saveAndFlush(new AccountHolder(unique(), "oidc", externalId));
      assertThat(identities.resolveActiveAccountHolder("oidc", externalId))
          .hasValueSatisfying(found -> assertThat(found.accountHolderId()).isEqualTo(holder.getId()));
      assertThat(identities.resolveActiveAccountHolder("google", externalId)).isEmpty();
      assertThat(identities.resolveActiveAccountHolder("oidc", "")).isEmpty();

      softDelete("account_holder", holder.getId());
      assertThat(identities.resolveActiveAccountHolder("oidc", externalId)).isEmpty();
      logs.assertNotContains(externalId);
    }

    @Test
    void storesTheDefaultEmptyJsonData() {
      AccountHolder holder = accountHolderRepository.saveAndFlush(new AccountHolder(unique(), "oidc", unique()));
      assertThat(jdbc.queryForObject("SELECT data::text FROM account_holder WHERE id = ?", String.class, holder.getId()))
          .isEqualTo("{}");
    }
  }

  @Nested
  class Provisioning {

    @Test
    void createsANewIdentityWithProvenanceOnlyAndAuditsItAtNotice() {
      String subject = unique();
      ProvisionedIdentity provisioned = identities.provisionFederatedIdentity(
          "google", subject, IdentityProvenance.signIn("https://accounts.google.com"));

      assertThat(provisioned.created()).isTrue();
      assertThat(identities.resolveVerifiedIdentity("google", subject))
          .hasValueSatisfying(found -> assertThat(found.authIdentityId()).isEqualTo(provisioned.authIdentityId()));
      String metadata = jdbc.queryForObject("SELECT app_metadata::text FROM auth_identity WHERE id = ?",
          String.class, provisioned.authIdentityId());
      assertThat(metadata).contains("\"provisionedVia\": \"signin\"").contains("accounts.google.com")
          .doesNotContain(subject);
      logs.assertLogged(Severity.NOTICE, AUDIT, "identity.provisioned provider=google");
      logs.assertNotContains(subject);
    }

    @Test
    void returnsTheExistingActiveIdentity() {
      String subject = unique();
      ProvisionedIdentity first = identities.provisionFederatedIdentity("google", subject, IdentityProvenance.signIn(null));
      ProvisionedIdentity second = identities.provisionFederatedIdentity("google", subject, IdentityProvenance.signIn(null));
      assertThat(second.created()).isFalse();
      assertThat(second.authIdentityId()).isEqualTo(first.authIdentityId());
      logs.assertLogged(Severity.INFO, RESOLUTION, "identity.provision.existing provider=google");
    }

    @Test
    void refusesToReviveADeactivatedIdentityAndWarnsOnTheAuditLogger() {
      String deletedBinding = unique();
      softDelete("provider_identity", binding("google", deletedBinding).getId());
      String deletedIdentity = unique();
      softDelete("auth_identity", binding("zalo", deletedIdentity).getAuthIdentity().getId());

      assertThatThrownBy(() -> identities.provisionFederatedIdentity("google", deletedBinding, IdentityProvenance.signIn(null)))
          .isInstanceOf(ConflictException.class);
      assertThatThrownBy(() -> identities.provisionFederatedIdentity("zalo", deletedIdentity, IdentityProvenance.signIn(null)))
          .isInstanceOf(ConflictException.class);
      logs.assertLogged(Severity.WARNING, AUDIT, "identity.provision.refused provider=google");
      logs.assertLogged(Severity.WARNING, AUDIT, "identity.provision.refused provider=zalo");
      assertThat(jdbc.queryForObject("SELECT count(*) FROM provider_identity WHERE entity_id IN (?, ?)",
          Long.class, deletedBinding, deletedIdentity)).isEqualTo(2);
      logs.assertNotContains(deletedBinding, deletedIdentity);
    }

    @Test
    void aSelfRegisteredSubjectGetsItsAccountHolderInTheSameTransactionOtherProvisioningGetsNone() {
      String buyer = unique();
      String staff = unique();
      ProvisionedIdentity created = identities.provisionSelfRegisteredIdentity("google", buyer, IdentityProvenance.signIn(null));
      identities.provisionFederatedIdentity("google", staff, IdentityProvenance.signIn(null));

      assertThat(created.created()).isTrue();
      assertThat(identities.resolveActiveAccountHolder("google", buyer)).isPresent();
      assertThat(identities.resolveActiveAccountHolder("google", staff)).isEmpty();
      logs.assertLogged(Severity.NOTICE, AUDIT, "identity.accountHolder.created provider=google");
      logs.assertNotContains(buyer, staff);
    }

    @Test
    void ensureCreatesAMissingHolderOnceAndNeverDuplicatesIt() {
      String subject = unique();
      identities.provisionFederatedIdentity("google", subject, IdentityProvenance.signIn(null));

      assertThat(identities.ensureAccountHolder("google", subject)).isTrue();
      assertThat(identities.ensureAccountHolder("google", subject)).isFalse();
      assertThat(identities.provisionSelfRegisteredIdentity("google", subject, IdentityProvenance.signIn(null)).created())
          .isFalse();
      assertThat(jdbc.queryForObject("SELECT count(*) FROM account_holder WHERE external_id = ? AND deleted_at IS NULL",
          Long.class, subject)).isEqualTo(1);
      assertThat(identities.ensureAccountHolder("google", unique())).isFalse();
    }

    @Test
    void ensureMakesANewHolderWhenTheOldOneWasSoftDeleted() {
      String subject = unique();
      identities.provisionSelfRegisteredIdentity("google", subject, IdentityProvenance.signIn(null));
      jdbc.update("UPDATE account_holder SET deleted_at = now() WHERE external_id = ?", subject);

      assertThat(identities.ensureAccountHolder("google", subject)).isTrue();
      assertThat(identities.resolveActiveAccountHolder("google", subject)).isPresent();
    }

    @Test
    void concurrentEnsureCreatesExactlyOneHolder() throws Exception {
      ExecutorService pool = Executors.newFixedThreadPool(4);
      try {
        for (int round = 0; round < 10; round++) {
          String subject = unique();
          identities.provisionFederatedIdentity("google", subject, IdentityProvenance.signIn(null));
          CountDownLatch start = new CountDownLatch(1);
          List<Future<Boolean>> calls = new ArrayList<>();
          for (int i = 0; i < 4; i++) {
            calls.add(pool.submit(() -> {
              start.await();
              return identities.ensureAccountHolder("google", subject);
            }));
          }
          start.countDown();
          int createdCount = 0;
          for (Future<Boolean> call : calls) {
            if (call.get(30, TimeUnit.SECONDS)) {
              createdCount++;
            }
          }
          assertThat(createdCount).isEqualTo(1);
          assertThat(jdbc.queryForObject("SELECT count(*) FROM account_holder WHERE external_id = ? AND deleted_at IS NULL",
              Long.class, subject)).isEqualTo(1);
        }
      } finally {
        pool.shutdownNow();
      }
    }

    @Test
    void rejectsBlankInput() {
      assertThatThrownBy(() -> identities.provisionFederatedIdentity("", unique(), IdentityProvenance.signIn(null)))
          .isInstanceOf(IllegalArgumentException.class);
      assertThatThrownBy(() -> identities.provisionFederatedIdentity("google", unique(), null))
          .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void concurrentProvisioningOfOneSubjectCreatesExactlyOneIdentity() throws Exception {
      ExecutorService pool = Executors.newFixedThreadPool(2);
      int conflicts = 0;
      try {
        for (int round = 0; round < 10; round++) {
          String subject = unique();
          CountDownLatch start = new CountDownLatch(1);
          List<Future<ProvisionedIdentity>> calls = new ArrayList<>();
          for (int i = 0; i < 2; i++) {
            calls.add(pool.submit(() -> {
              start.await();
              return identities.provisionFederatedIdentity("google", subject, IdentityProvenance.signIn(null));
            }));
          }
          start.countDown();
          List<ProvisionedIdentity> results = new ArrayList<>();
          for (Future<ProvisionedIdentity> call : calls) {
            try {
              results.add(call.get(30, TimeUnit.SECONDS));
            } catch (java.util.concurrent.ExecutionException failure) {
              assertThat(failure.getCause()).isInstanceOf(ConflictException.class);
              conflicts++;
            }
          }
          assertThat(results.stream().filter(ProvisionedIdentity::created)).hasSize(1);
          assertThat(results.stream().map(ProvisionedIdentity::authIdentityId).distinct()).hasSize(1);
          assertThat(jdbc.queryForObject("SELECT count(*) FROM provider_identity WHERE entity_id = ?", Long.class, subject))
              .isEqualTo(1);
          assertThat(jdbc.queryForObject(
              "SELECT count(*) FROM auth_identity a WHERE a.deleted_at IS NULL AND NOT EXISTS (SELECT 1 FROM provider_identity p WHERE p.auth_identity_id = a.id) "
                  + "AND a.app_metadata->>'provisionedVia' = 'signin'", Long.class)).isZero();
        }
      } finally {
        pool.shutdownNow();
      }
      // Either outcome is correct for the loser: 409 (raced past the check) or the winner's identity.
      System.out.println("identity provisioning race: conflicts observed in 10 rounds = " + conflicts);
    }
  }

  @Nested
  class UserLookup {

    @Test
    void findsOneActiveUserIgnoringCaseAndWhitespace() {
      String id = unique();
      String email = "Staff-" + id.substring(0, 8) + "@Example.test";
      userRepository.saveAndFlush(new User(id, email));
      assertThat(userLookup.findActiveUserIdByEmail("  " + email.toLowerCase() + " ")).contains(id);
      assertThat(userLookup.isActiveUser(id)).isTrue();
      logs.assertNotContains(email, email.toLowerCase());
    }

    @Test
    void failsClosedOnCaseDuplicatesAndIgnoresDeletedOrInvalid() {
      String local = "dup-" + unique().substring(0, 8);
      userRepository.saveAndFlush(new User(unique(), local + "@example.test"));
      userRepository.saveAndFlush(new User(unique(), local.toUpperCase() + "@example.test"));
      assertThat(userLookup.findActiveUserIdByEmail(local + "@example.test")).isEmpty();
      logs.assertLogged(Severity.ERROR, UserLookupService.class.getName(), "identity.userLookup.ambiguous matches=2");

      String deleted = unique();
      userRepository.saveAndFlush(new User(deleted, "gone-" + deleted.substring(0, 8) + "@example.test"));
      softDelete("\"user\"", deleted);
      assertThat(userLookup.findActiveUserIdByEmail("gone-" + deleted.substring(0, 8) + "@example.test")).isEmpty();
      assertThat(userLookup.isActiveUser(deleted)).isFalse();
      assertThat(userLookup.findActiveUserIdByEmail("no-at-sign")).isEmpty();
      assertThat(userLookup.findActiveUserIdByEmail("@example.test")).isEmpty();
      assertThat(userLookup.isActiveUser(" ")).isFalse();
    }
  }

  @Nested
  class Preferences {

    private String activeUser() {
      String id = unique();
      userRepository.saveAndFlush(new User(id, "pref-" + id + "@example.test"));
      return id;
    }

    @Test
    void putGetListReplaceAndRemove() {
      String user = activeUser();
      preferences.put(user, "ui.theme", "\"dark\"");
      preferences.put(user, "locale", "{\"language\":\"vi-VN\"}");
      preferences.put(user, "ui.theme", "\"light\"");

      assertThat(preferences.get(user, "ui.theme")).hasValueSatisfying(view -> assertThat(view.value()).isEqualTo("\"light\""));
      assertThat(preferences.list(user)).extracting(view -> view.key()).containsExactly("locale", "ui.theme");
      assertThat(jdbc.queryForObject("SELECT count(*) FROM user_preference WHERE user_id = ?", Long.class, user)).isEqualTo(2);

      assertThat(preferences.remove(user, "ui.theme")).isTrue();
      assertThat(preferences.remove(user, "ui.theme")).isFalse();
      assertThat(preferences.get(user, "ui.theme")).isEmpty();

      preferences.put(user, "ui.theme", "\"dark\"");
      assertThat(preferences.get(user, "ui.theme")).hasValueSatisfying(view -> assertThat(view.value()).isEqualTo("\"dark\""));
      assertThat(jdbc.queryForObject("SELECT count(*) FROM user_preference WHERE user_id = ? AND \"key\" = 'ui.theme'",
          Long.class, user)).isEqualTo(2);
      logs.assertNotContains("vi-VN");
    }

    @Test
    void rejectsWritesForMissingOrDeletedUsers() {
      assertThatThrownBy(() -> preferences.put(unique(), "k", "1")).isInstanceOf(ResourceNotFoundException.class);
      String deleted = activeUser();
      softDelete("\"user\"", deleted);
      assertThatThrownBy(() -> preferences.put(deleted, "k", "1")).isInstanceOf(ResourceNotFoundException.class);
      assertThatThrownBy(() -> preferences.remove(deleted, "k")).isInstanceOf(ResourceNotFoundException.class);
    }

    @Test
    void rejectsInvalidKeysAndValues() {
      String user = activeUser();
      for (String bad : new String[] {"{", "not json", "", "   ", "1 2", "{\"a\":1} trailing"}) {
        assertThatThrownBy(() -> preferences.put(user, "k", bad)).as(bad).isInstanceOf(BadRequestException.class);
      }
      assertThatThrownBy(() -> preferences.put(user, "k", null)).isInstanceOf(BadRequestException.class);
      assertThatThrownBy(() -> preferences.put(user, "", "1")).isInstanceOf(BadRequestException.class);
      assertThatThrownBy(() -> preferences.put(user, "k".repeat(256), "1")).isInstanceOf(BadRequestException.class);
      assertThat(preferences.list(user)).isEmpty();
    }
  }
}
