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

  private static final List<String> IAM_ADDITIONS = List.of("platform.workflows.operate", "platform.iam.mfa.reset", "platform.iam.clients.manage",
      "platform.notifications.read", "platform.search.read", "platform.ui.defaults.manage", "platform.chat.moderate", "platform.workflows.read");

  private final DefaultPlatformRoles defaults = new DefaultPlatformRoles();

  @Test
  void templatesEqualTheSourceTemplatesInOrder() throws IOException {
    List<String> expected = StorePermissionParityTest.fixtureLines("/rbac/default-platform-roles.txt");
    List<String> actual = defaults.templates().stream()
        .map(template -> template.code() + "|" + template.name() + "|"
            + template.permissionCodes().stream().filter(code -> !IAM_ADDITIONS.contains(code))
                .sorted().collect(Collectors.joining(",")))
        .toList();
    // The IAM additions (user decision 2026-12-03, Q21, Q18) are compared apart, below.
    List<String> expectedWithoutAdditions = expected.stream().map(line -> {
      String[] parts = line.split("\\|", 3);
      return parts[0] + "|" + parts[1] + "|" + Arrays.stream(parts[2].split(","))
          .filter(code -> !IAM_ADDITIONS.contains(code)).collect(Collectors.joining(","));
    }).toList();
    assertThat(actual).containsExactlyElementsOf(expectedWithoutAdditions);
    assertThat(defaults.templates().getFirst().permissionCodes()).containsAll(IAM_ADDITIONS);
    assertThat(defaults.templates().getLast().permissionCodes()).doesNotContainAnyElementsOf(IAM_ADDITIONS);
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
