package com.mnd.iam.domain.rbac.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.domain.rbac.dto.StorePermission;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** E02-T01: the default role templates equal store-api's {@code DefaultStoreRoles} (refreshed in E02-T05, see the fixture header). */
class DefaultStoreRolesParityTest {

  private final DefaultStoreRoles defaults = new DefaultStoreRoles();

  @Test
  void templatesEqualTheSourceTemplatesInOrder() throws IOException {
    List<String> expected;
    try (InputStream in = getClass().getResourceAsStream("/rbac/default-store-roles.txt")) {
      assertThat(in).isNotNull();
      expected = new String(in.readAllBytes(), StandardCharsets.UTF_8).lines()
          .filter(line -> !line.isBlank() && !line.startsWith("#"))
          .toList();
    }
    List<String> actual = defaults.templates().stream()
        .map(template -> template.code() + "|" + template.name() + "|"
            + template.permissionCodes().stream().sorted().collect(Collectors.joining(",")))
        .toList();
    assertThat(actual).containsExactlyElementsOf(expected);
  }

  @Test
  void ownerHoldsEveryCodeAndEveryTemplateCodeIsInTheCatalog() {
    DefaultStoreRoleTemplate owner = defaults.templates().getFirst();
    assertThat(owner.code()).isEqualTo(DefaultStoreRoles.OWNER);
    assertThat(owner.permissionCodes())
        .containsExactlyInAnyOrderElementsOf(Arrays.stream(StorePermission.values()).map(StorePermission::code).toList());
    defaults.templates().forEach(template -> template.permissionCodes()
        .forEach(code -> assertThat(StorePermission.fromCode(code)).as(template.code() + " " + code).isPresent()));
  }
}
