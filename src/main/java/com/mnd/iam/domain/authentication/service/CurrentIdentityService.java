package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.authentication.dto.CurrentIdentityView;
import com.mnd.iam.domain.identity.dto.UserProfileView;
import com.mnd.iam.domain.identity.service.UserProfileContract;
import com.mnd.iam.domain.mfa.service.MfaStatusContract;
import com.mnd.iam.domain.rbac.dto.ResolvedPermissions;
import com.mnd.iam.domain.rbac.service.PermissionResolutionContract;
import java.util.Comparator;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
class CurrentIdentityService implements CurrentIdentityContract {

  private static final Logger log = LoggerFactory.getLogger(CurrentIdentityService.class);

  private final UserProfileContract profiles;
  private final MfaStatusContract mfa;
  private final PermissionResolutionContract permissions;

  CurrentIdentityService(UserProfileContract profiles, MfaStatusContract mfa, PermissionResolutionContract permissions) {
    this.profiles = profiles;
    this.mfa = mfa;
    this.permissions = permissions;
  }

  @Override
  public CurrentIdentityView describe(String authIdentityId) {
    log.debug("authentication.me.describe.start identity={}", LogSafe.id(authIdentityId));
    Optional<UserProfileView> profile = profiles.findActiveProfile(authIdentityId);
    ResolvedPermissions resolved = permissions.resolve(authIdentityId);
    CurrentIdentityView view = new CurrentIdentityView(authIdentityId, profile.map(UserProfileView::id).orElse(null),
        profile.map(UserProfileView::email).orElse(null), false, mfa.hasEnabledFactor(authIdentityId),
        resolved.platformPermissions(),
        resolved.storePermissions().entrySet().stream().sorted(Comparator.comparing(java.util.Map.Entry::getKey))
            .map(e -> new CurrentIdentityView.StorePermissions(e.getKey(), e.getValue())).toList());
    log.info("authentication.me.described identity={} stores={}", LogSafe.id(authIdentityId), view.stores().size());
    return view;
  }
}
