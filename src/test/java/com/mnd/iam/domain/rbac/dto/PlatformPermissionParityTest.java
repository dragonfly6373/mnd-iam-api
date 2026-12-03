package com.mnd.iam.domain.rbac.dto;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/** E02-T02: the platform permission catalog equals store-api's {@code PlatformPermission} (see the fixture header). */
class PlatformPermissionParityTest {

  /** Codes IAM has by user decision 2026-12-03 (Q21, Q18) that the store-api snapshot may not carry yet. */
  static final List<String> IAM_ADDITIONS = List.of("platform.workflows.operate", "platform.iam.mfa.reset", "platform.iam.clients.manage",
      "platform.notifications.read", "platform.search.read", "platform.ui.defaults.manage", "platform.chat.moderate", "platform.workflows.read");

  @Test
  void codesEqualTheSourceCatalogInOrderPlusTheIamAdditions() throws IOException {
    List<String> fixture = StorePermissionParityTest.fixtureLines("/rbac/platform-permissions.txt");
    List<String> expected = new java.util.ArrayList<>(fixture);
    IAM_ADDITIONS.stream().filter(code -> !fixture.contains(code)).forEach(expected::add);
    assertThat(expected).hasSize(23);
    assertThat(Arrays.stream(PlatformPermission.values()).map(PlatformPermission::code).toList())
        .containsExactlyElementsOf(expected);
  }

  @Test
  void platformCodesNeverOverlapStoreCodes() {
    for (PlatformPermission permission : PlatformPermission.values()) {
      assertThat(permission.code()).startsWith("platform.");
      assertThat(StorePermission.fromCode(permission.code())).isEmpty();
    }
  }

  @Test
  void fromCodeFindsOnlyExactCodes() {
    for (PlatformPermission permission : PlatformPermission.values()) {
      assertThat(PlatformPermission.fromCode(permission.code())).contains(permission);
    }
    assertThat(PlatformPermission.fromCode(null)).isEmpty();
    assertThat(PlatformPermission.fromCode("PLATFORM.ROLES.MANAGE")).isEmpty();
    assertThat(PlatformPermission.fromCode("store.roles.manage")).isEmpty();
  }
}
