package com.mnd.iam.domain.rbac.dto;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/** E02-T02: the platform permission catalog equals store-api's {@code PlatformPermission} (see the fixture header). */
class PlatformPermissionParityTest {

  @Test
  void codesEqualTheSourceCatalogInOrder() throws IOException {
    List<String> expected = StorePermissionParityTest.fixtureLines("/rbac/platform-permissions.txt");
    assertThat(expected).hasSize(15);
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
