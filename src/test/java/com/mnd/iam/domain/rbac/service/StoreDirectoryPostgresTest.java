package com.mnd.iam.domain.rbac.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.rbac.dto.StoreDirectoryChange;
import com.mnd.iam.domain.rbac.dto.StoreDirectoryChange.Outcome;
import com.mnd.iam.domain.rbac.dto.StoreStatus;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** E01-T03 / ADR-003: the store directory on PostgreSQL 18. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class StoreDirectoryPostgresTest {

  private static final String SERVICE = StoreDirectoryService.class.getName();
  private static final String AUDIT = "audit.rbac.store_directory";
  private static final OffsetDateTime T0 = OffsetDateTime.of(2026, 11, 20, 8, 0, 0, 0, ZoneOffset.UTC);

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired StoreDirectory stores;
  @Autowired StoreDirectoryContract directory;
  @Autowired JdbcTemplate jdbc;

  private static String store() {
    return "store_" + UUID.randomUUID();
  }

  @Test
  void blankAndUnknownStoresAreNeverActive() {
    assertThat(stores.isActiveStore(null)).isFalse();
    assertThat(stores.isActiveStore(" ")).isFalse();
    assertThat(stores.isActiveStore(store())).isFalse();
  }

  @Test
  void followsTheLifecycleAndAuditsEachStatusChangeAtNotice() {
    String store = store();
    assertThat(directory.applyChange(store, StoreStatus.ACTIVE, T0).outcome()).isEqualTo(Outcome.REGISTERED);
    assertThat(stores.isActiveStore(store)).isTrue();
    logs.assertLogged(Severity.NOTICE, AUDIT, "rbac.storeDirectory.registered store=" + store + " status=active");

    assertThat(directory.applyChange(store, StoreStatus.DEACTIVATED, T0.plusMinutes(1)).outcome()).isEqualTo(Outcome.CHANGED);
    assertThat(stores.isActiveStore(store)).isFalse();
    logs.assertLogged(Severity.NOTICE, AUDIT,
        "rbac.storeDirectory.changed store=" + store + " status=deactivated previousStatus=active");

    assertThat(directory.applyChange(store, StoreStatus.ACTIVE, T0.plusMinutes(2)).outcome()).isEqualTo(Outcome.CHANGED);
    assertThat(stores.isActiveStore(store)).isTrue();
  }

  @Test
  void ignoresOlderAndReplayedChanges() {
    String store = store();
    directory.applyChange(store, StoreStatus.DEACTIVATED, T0.plusMinutes(5));

    StoreDirectoryChange older = directory.applyChange(store, StoreStatus.ACTIVE, T0);
    assertThat(older.outcome()).isEqualTo(Outcome.STALE);
    assertThat(older.status()).isEqualTo(StoreStatus.DEACTIVATED);
    assertThat(older.sourceChangedAt()).isEqualTo(T0.plusMinutes(5));

    StoreDirectoryChange replay = directory.applyChange(store, StoreStatus.DEACTIVATED, T0.plusMinutes(5));
    assertThat(replay.outcome()).isEqualTo(Outcome.STALE);
    assertThat(stores.isActiveStore(store)).isFalse();
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.storeDirectory.change.stale store=" + store);
    logs.assertNothingAtOrAbove(Severity.WARNING, SERVICE);
  }

  @Test
  void aNewerChangeWithTheSameStatusOnlyMovesTheTime() {
    String store = store();
    directory.applyChange(store, StoreStatus.ACTIVE, T0);
    StoreDirectoryChange same = directory.applyChange(store, StoreStatus.ACTIVE, T0.plusSeconds(30));
    assertThat(same.outcome()).isEqualTo(Outcome.UNCHANGED);
    assertThat(same.sourceChangedAt()).isEqualTo(T0.plusSeconds(30));
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.storeDirectory.change.unchanged store=" + store);
  }

  @Test
  void rejectsInvalidChanges() {
    assertThatThrownBy(() -> directory.applyChange(" ", StoreStatus.ACTIVE, T0)).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> directory.applyChange("s".repeat(256), StoreStatus.ACTIVE, T0)).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> directory.applyChange(store(), null, T0)).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> directory.applyChange(store(), StoreStatus.ACTIVE, null)).isInstanceOf(BadRequestException.class);
    String future = store();
    assertThatThrownBy(() -> directory.applyChange(future, StoreStatus.ACTIVE, OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(10)))
        .isInstanceOf(BadRequestException.class);
    assertThat(stores.isActiveStore(future)).isFalse();
    assertThat(directory.applyChange(store(), StoreStatus.ACTIVE, OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(1)).outcome())
        .as("small clock skew is accepted").isEqualTo(Outcome.REGISTERED);
    logs.assertLogged(Severity.INFO, SERVICE, "rbac.storeDirectory.change.rejected reason=changedAtInFuture");
  }

  @Test
  void statusCodesParseIgnoringCaseAndAreStoredLowerCase() {
    assertThat(StoreStatus.fromCode(" Active ")).contains(StoreStatus.ACTIVE);
    assertThat(StoreStatus.fromCode("closed")).isEmpty();
    String store = store();
    directory.applyChange(store, StoreStatus.DEACTIVATED, T0);
    assertThat(jdbc.queryForObject("SELECT status FROM store_directory WHERE store_id = ?", String.class, store))
        .isEqualTo("deactivated");
  }

  @Test
  void concurrentFirstPushesKeepOneRowWithTheNewestStatus() throws Exception {
    ExecutorService pool = Executors.newFixedThreadPool(2);
    try {
      for (int round = 0; round < 10; round++) {
        String store = store();
        CountDownLatch start = new CountDownLatch(1);
        List<Future<StoreDirectoryChange>> pushes = new ArrayList<>();
        pushes.add(pool.submit(() -> {
          start.await();
          return directory.applyChange(store, StoreStatus.ACTIVE, T0);
        }));
        pushes.add(pool.submit(() -> {
          start.await();
          return directory.applyChange(store, StoreStatus.DEACTIVATED, T0.plusSeconds(1));
        }));
        start.countDown();
        List<Outcome> outcomes = new ArrayList<>();
        for (Future<StoreDirectoryChange> push : pushes) {
          outcomes.add(push.get(30, TimeUnit.SECONDS).outcome());
        }
        assertThat(outcomes).containsOnlyOnce(Outcome.REGISTERED);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM store_directory WHERE store_id = ?", Long.class, store))
            .isEqualTo(1);
        assertThat(stores.isActiveStore(store)).as("the newer push (deactivated) wins").isFalse();
      }
    } finally {
      pool.shutdownNow();
    }
  }
}
