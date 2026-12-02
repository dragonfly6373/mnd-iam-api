package com.mnd.iam.domain.rbac.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.dto.StorePermissionParityTest;
import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** E02-T02: the default platform roles equal store-api's {@code DefaultPlatformRoles} (see the fixture header). */
class DefaultPlatformRolesParityTest {

  private final DefaultPlatformRoles defaults = new DefaultPlatformRoles();

  @Test
  void templatesEqualTheSourceTemplatesInOrder() throws IOException {
    List<String> expected = StorePermissionParityTest.fixtureLines("/rbac/default-platform-roles.txt");
    List<String> actual = defaults.templates().stream()
        .map(template -> template.code() + "|" + template.name() + "|"
            + template.permissionCodes().stream().sorted().collect(Collectors.joining(",")))
        .toList();
    assertThat(actual).containsExactlyElementsOf(expected);
  }

  @Test
  void adminHoldsEveryCodeAndEveryTemplateCodeIsInTheCatalog() {
    DefaultPlatformRoleTemplate admin = defaults.templates().getFirst();
    assertThat(admin.code()).isEqualTo(DefaultPlatformRoles.ADMIN);
    assertThat(admin.permissionCodes()).containsExactlyInAnyOrderElementsOf(
        Arrays.stream(PlatformPermission.values()).map(PlatformPermission::code).toList());
    defaults.templates().forEach(template -> template.permissionCodes()
        .forEach(code -> assertThat(PlatformPermission.fromCode(code)).as(template.code() + " " + code).isPresent()));
  }
}
