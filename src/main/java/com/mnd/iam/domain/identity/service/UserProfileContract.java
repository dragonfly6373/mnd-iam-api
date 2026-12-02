package com.mnd.iam.domain.identity.service;

import com.mnd.iam.domain.identity.dto.UserProfileView;
import java.util.Optional;

/** Read-only access to the staff {@code user} profile of an auth identity, for UserInfo (E03-T05). */
public interface UserProfileContract {

  /** The active profile of the identity; empty for a blank id, no profile (a customer), or a soft-deleted profile. */
  Optional<UserProfileView> findActiveProfile(String authIdentityId);
}
