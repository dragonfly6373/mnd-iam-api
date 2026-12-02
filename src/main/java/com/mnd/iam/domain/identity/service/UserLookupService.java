package com.mnd.iam.domain.identity.service;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.repository.AuthIdentityRepository;
import com.mnd.iam.domain.identity.repository.UserRepository;
import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** {@link UserLookupContract}, same behavior and log levels as store-api. Never logs the email. */
@Service
class UserLookupService implements UserLookupContract {

  private static final Logger log = LoggerFactory.getLogger(UserLookupService.class);

  /** RFC 5321 limit on a forward path; anything longer cannot be a stored email. */
  static final int MAX_EMAIL_LENGTH = 320;

  private final UserRepository users;
  private final AuthIdentityRepository identities;

  UserLookupService(UserRepository users, AuthIdentityRepository identities) {
    this.users = users;
    this.identities = identities;
  }

  @Override
  @Transactional(readOnly = true)
  public Optional<String> findActiveUserIdByEmail(String email) {
    log.debug("identity.userLookup.byEmail.start");
    String normalized = email == null ? "" : email.strip();
    if (normalized.isEmpty() || normalized.length() > MAX_EMAIL_LENGTH || normalized.indexOf('@') <= 0) {
      log.info("identity.userLookup.notFound reason=invalidEmail");
      return Optional.empty();
    }
    List<String> matches = users.findActiveIdsByEmailIgnoreCase(normalized);
    if (matches.isEmpty()) {
      log.info("identity.userLookup.notFound reason=noActiveUser");
      return Optional.empty();
    }
    if (matches.size() > 1) {
      // Two active users whose emails differ only in case: fail closed; an operator fixes it.
      log.error("identity.userLookup.ambiguous matches={} users={}", matches.size(),
          matches.stream().map(LogSafe::id).toList());
      return Optional.empty();
    }
    log.info("identity.userLookup.resolved user={}", LogSafe.id(matches.get(0)));
    return Optional.of(matches.get(0));
  }

  @Override
  @Transactional(readOnly = true)
  public boolean isActiveUser(String userId) {
    log.debug("identity.userLookup.byId.start user={}", LogSafe.id(userId));
    if (userId == null || userId.isBlank()) {
      log.info("identity.userLookup.userChecked active=false reason=blankId");
      return false;
    }
    boolean active = users.existsByIdAndDeletedAtIsNull(userId);
    log.info("identity.userLookup.userChecked user={} active={}", LogSafe.id(userId), active);
    return active;
  }

  @Override
  @Transactional(readOnly = true)
  public boolean isActiveAuthIdentity(String authIdentityId) {
    log.debug("identity.userLookup.identity.start identity={}", LogSafe.id(authIdentityId));
    if (authIdentityId == null || authIdentityId.isBlank()) {
      log.info("identity.userLookup.identityChecked active=false reason=blankId");
      return false;
    }
    boolean active = identities.existsByIdAndDeletedAtIsNull(authIdentityId);
    log.info("identity.userLookup.identityChecked identity={} active={}", LogSafe.id(authIdentityId), active);
    return active;
  }

  @Override
  @Transactional(readOnly = true)
  public boolean hasDeletedUserProfile(String userId) {
    log.debug("identity.userLookup.deletedProfile.start user={}", LogSafe.id(userId));
    return userId != null && !userId.isBlank() && users.existsByIdAndDeletedAtIsNotNull(userId);
  }
}
