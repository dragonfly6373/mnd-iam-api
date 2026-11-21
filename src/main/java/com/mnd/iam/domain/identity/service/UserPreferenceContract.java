package com.mnd.iam.domain.identity.service;

import com.mnd.iam.domain.identity.dto.UserPreferenceView;
import java.util.List;
import java.util.Optional;

/**
 * Preferences of active users: one JSON value per key (E01-T02 D3). Keys are 1–255 characters.
 * Writes for a missing or deleted user are rejected ({@code 404}); an invalid key or a value that
 * is not JSON is {@code 400}.
 */
public interface UserPreferenceContract {

  List<UserPreferenceView> list(String userId);

  Optional<UserPreferenceView> get(String userId, String key);

  /** Creates or replaces the value of {@code key}. */
  UserPreferenceView put(String userId, String key, String jsonValue);

  /** Soft-deletes {@code key}; returns whether there was an active value. */
  boolean remove(String userId, String key);
}
