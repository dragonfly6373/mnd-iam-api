package com.mnd.iam.domain.rbac.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.dto.PlatformPermissionView;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Every platform code has a one-line description for the role editor's pick list. */
class PlatformPermissionCatalogTest {

  @Test
  void listsEveryCatalogCodeInOrderWithADescription() {
    List<PlatformPermissionView> all = PlatformPermissionCatalog.all();
    assertThat(all.stream().map(PlatformPermissionView::code).toList())
        .containsExactlyElementsOf(Arrays.stream(PlatformPermission.values()).map(PlatformPermission::code).toList());
    assertThat(all).hasSize(23).allSatisfy(view -> assertThat(view.description()).isNotBlank().doesNotContain("\n"));
  }
}
