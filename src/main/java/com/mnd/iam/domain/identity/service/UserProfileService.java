package com.mnd.iam.domain.identity.service;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.dto.UserProfileView;
import com.mnd.iam.domain.identity.repository.UserRepository;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** {@link UserProfileContract}. Logs only that a profile was found, never its content. */
@Service
class UserProfileService implements UserProfileContract {

  private static final Logger log = LoggerFactory.getLogger(UserProfileService.class);

  private final UserRepository users;

  UserProfileService(UserRepository users) {
    this.users = users;
  }

  @Override
  @Transactional(readOnly = true)
  public Optional<UserProfileView> findActiveProfile(String authIdentityId) {
    if (authIdentityId == null || authIdentityId.isBlank()) {
      return Optional.empty();
    }
    Optional<UserProfileView> profile = users.findByIdAndDeletedAtIsNull(authIdentityId)
        .map(user -> new UserProfileView(user.getId(), user.getEmail(), user.getFirstName(), user.getLastName(),
            user.getAvatarUrl()));
    log.debug("identity.userProfile.read identity={} found={}", LogSafe.id(authIdentityId), profile.isPresent());
    return profile;
  }
}
