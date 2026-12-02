package com.mnd.iam.domain.identity.service;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.dto.UserProfileView;
import com.mnd.iam.domain.identity.repository.UserRepository;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.domain.identity.model.User;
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

  @Override
  @Transactional(readOnly = true)
  public boolean isEmailInUse(String email) {
    return email != null && !email.isBlank() && !users.findActiveIdsByEmailIgnoreCase(email.trim()).isEmpty();
  }

  @Override
  @Transactional
  public void createStaffProfile(String authIdentityId, String email, String firstName, String lastName) {
    String normalized = email.trim().toLowerCase(java.util.Locale.ROOT);
    users.findActiveIdsByEmailIgnoreCase(normalized).stream().filter(id -> !id.equals(authIdentityId)).findAny()
        .ifPresent(id -> {
          throw new ConflictException("An incompatible user profile already exists");
        });
    Optional<User> existing = users.findById(authIdentityId);
    if (existing.isPresent()) {
      User found = existing.get();
      if (found.getDeletedAt() != null || !found.getEmail().equalsIgnoreCase(normalized)) {
        throw new ConflictException("An incompatible user profile already exists");
      }
      log.debug("identity.userProfile.exists identity={}", LogSafe.id(authIdentityId));
      return;
    }
    User created = new User(authIdentityId, normalized);
    created.setNames(firstName, lastName);
    users.save(created);
    log.info("identity.userProfile.created identity={} via=invitation", LogSafe.id(authIdentityId));
  }
}
