package com.mnd.iam.domain.identity.service;

import com.mnd.iam.domain.identity.dto.UserProfileView;
import java.util.Optional;

/** Access to the staff {@code user} profile of an auth identity: UserInfo (E03-T05) and invitations (E02-T04). */
public interface UserProfileContract {

  /** The active profile of the identity; empty for a blank id, no profile (a customer), or a soft-deleted profile. */
  Optional<UserProfileView> findActiveProfile(String authIdentityId);

  /** Whether any active staff profile has this email, ignoring case and surrounding whitespace; false for a blank email. */
  boolean isEmailInUse(String email);

  /**
   * Creates the staff profile of an identity that accepted an invitation, or returns when exactly this profile already
   * exists (same id, same email, active). Names are set only on creation. Joins the caller's transaction.
   *
   * @throws com.mnd.iam.common.exception.ConflictException when another active profile has the email, or this identity's
   *     profile is deleted or has another email
   */
  void createStaffProfile(String authIdentityId, String email, String firstName, String lastName);
}
