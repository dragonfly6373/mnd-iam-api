package com.mnd.iam.domain.rbac.dto;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/** E02-T01: the store permission catalog equals store-api's {@code StorePermission} (refreshed in E02-T05, see the fixture header). */
public class StorePermissionParityTest {

  public static List<String> fixtureLines(String resource) throws IOException {
    try (InputStream in = StorePermissionParityTest.class.getResourceAsStream(resource)) {
      assertThat(in).as(resource).isNotNull();
      return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines()
          .filter(line -> !line.isBlank() && !line.startsWith("#"))
          .toList();
    }
  }

  @Test
  void codesEqualTheSourceCatalogInOrder() throws IOException {
    List<String> expected = fixtureLines("/rbac/store-permissions.txt");
    assertThat(expected).hasSize(28);
    assertThat(Arrays.stream(StorePermission.values()).map(StorePermission::code).toList())
        .containsExactlyElementsOf(expected);
  }

  @Test
  void fromCodeFindsOnlyExactCodes() {
    for (StorePermission permission : StorePermission.values()) {
      assertThat(StorePermission.fromCode(permission.code())).contains(permission);
    }
    assertThat(StorePermission.fromCode(null)).isEmpty();
    assertThat(StorePermission.fromCode("")).isEmpty();
    assertThat(StorePermission.fromCode(" ")).isEmpty();
    assertThat(StorePermission.fromCode("store.roles.unknown")).isEmpty();
    assertThat(StorePermission.fromCode("STORE.ROLES.MANAGE")).isEmpty();
  }
}
