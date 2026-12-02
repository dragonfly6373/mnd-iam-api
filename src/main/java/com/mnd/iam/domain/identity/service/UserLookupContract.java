package com.mnd.iam.domain.identity.service;

import java.util.Optional;

/**
 * Read-only lookup of staff users (store-api {@code IamUserLookupContract}). A user's id is its
 * auth identity id. Customers have no {@code user} row. Only ids are returned.
 */
public interface UserLookupContract {

  /**
   * The id of the one active user with this email, ignoring case and surrounding whitespace.
   * Empty for a blank or malformed email, no active user, or several active users whose emails
   * differ only in case (fails closed).
   */
  Optional<String> findActiveUserIdByEmail(String email);

  /** Whether {@code userId} is an active user; false for a blank id. */
  boolean isActiveUser(String userId);

  /**
   * Whether {@code authIdentityId} is an active (not soft-deleted) auth identity; false for a blank
   * id. Role grants need an active auth identity, not a {@code user} row (store-api SAD §10,
   * "Assignment identity").
   */
  boolean isActiveAuthIdentity(String authIdentityId);

  /**
   * Whether a {@code user} profile exists for {@code userId} and is soft-deleted; false for a blank id or no
   * profile. A deleted profile holds no store permissions (store-api resolution); an identity with no profile keeps them.
   */
  boolean hasDeletedUserProfile(String userId);
}
