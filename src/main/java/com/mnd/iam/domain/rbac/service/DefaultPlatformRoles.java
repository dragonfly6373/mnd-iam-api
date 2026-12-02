package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * The default platform roles (store-api ADR-036 D4), copied from store-api {@code DefaultPlatformRoles}
 * on 2026-12-02: {@code platform-admin} holds every platform permission, so a code appended to the catalog
 * reaches it at the next startup, and {@code platform-feedback-analyst} holds the two feedback permissions.
 * {@code DefaultPlatformRolesParityTest} compares them with {@code src/test/resources/rbac/default-platform-roles.txt}.
 */
@Component
public class DefaultPlatformRoles {

  public static final String ADMIN = "platform-admin";
  public static final String FEEDBACK_ANALYST = "platform-feedback-analyst";

  private final List<DefaultPlatformRoleTemplate> templates;

  @Autowired
  public DefaultPlatformRoles() {
    this(List.of(
        new DefaultPlatformRoleTemplate(ADMIN, "Platform admin", codes(PlatformPermission.values())),
        new DefaultPlatformRoleTemplate(FEEDBACK_ANALYST, "Platform feedback analyst", codes(
            PlatformPermission.PLATFORM_FEEDBACK_SURVEYS_MANAGE,
            PlatformPermission.PLATFORM_FEEDBACK_IDEAS_MANAGE))));
  }

  /** For tests of the startup verifier. */
  DefaultPlatformRoles(List<DefaultPlatformRoleTemplate> templates) {
    this.templates = List.copyOf(templates);
  }

  public List<DefaultPlatformRoleTemplate> templates() {
    return templates;
  }

  private static Set<String> codes(PlatformPermission... permissions) {
    return Arrays.stream(permissions).map(PlatformPermission::code).collect(Collectors.toSet());
  }
}
