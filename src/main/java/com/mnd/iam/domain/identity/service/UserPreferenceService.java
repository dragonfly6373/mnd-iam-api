package com.mnd.iam.domain.identity.service;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.dto.UserPreferenceView;
import com.mnd.iam.domain.identity.model.UserPreference;
import com.mnd.iam.domain.identity.repository.UserPreferenceRepository;
import com.mnd.iam.domain.identity.repository.UserRepository;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** {@link UserPreferenceContract}. Logs keys and user ids only, never values. */
@Service
class UserPreferenceService implements UserPreferenceContract {

  private static final Logger log = LoggerFactory.getLogger(UserPreferenceService.class);

  static final int MAX_KEY_LENGTH = 255;

  private final UserPreferenceRepository preferences;
  private final UserRepository users;
  private final JsonMapper json;

  UserPreferenceService(UserPreferenceRepository preferences, UserRepository users, JsonMapper json) {
    this.preferences = preferences;
    this.users = users;
    this.json = json;
  }

  @Override
  @Transactional(readOnly = true)
  public List<UserPreferenceView> list(String userId) {
    log.debug("identity.preference.list.start user={}", LogSafe.id(userId));
    List<UserPreferenceView> views = isBlank(userId) ? List.of()
        : preferences.findAllByUserIdAndDeletedAtIsNullOrderByKey(userId).stream().map(UserPreferenceService::view).toList();
    log.info("identity.preference.listed user={} count={}", LogSafe.id(userId), views.size());
    return views;
  }

  @Override
  @Transactional(readOnly = true)
  public Optional<UserPreferenceView> get(String userId, String key) {
    log.debug("identity.preference.get.start user={} key={}", LogSafe.id(userId), LogSafe.id(key));
    Optional<UserPreferenceView> view = isBlank(userId) || isBlank(key) ? Optional.empty()
        : preferences.findByUserIdAndKeyAndDeletedAtIsNull(userId, key).map(UserPreferenceService::view);
    log.info("identity.preference.got user={} key={} found={}", LogSafe.id(userId), LogSafe.id(key), view.isPresent());
    return view;
  }

  @Override
  @Transactional
  public UserPreferenceView put(String userId, String key, String jsonValue) {
    log.debug("identity.preference.put.start user={} key={}", LogSafe.id(userId), LogSafe.id(key));
    requireKey(key);
    requireJson(jsonValue);
    requireActiveUser(userId, "put");
    UserPreference preference = preferences.findByUserIdAndKeyAndDeletedAtIsNull(userId, key)
        .map(existing -> {
          existing.setValue(jsonValue);
          return existing;
        })
        .orElseGet(() -> new UserPreference(UUID.randomUUID().toString(), userId, key, jsonValue));
    UserPreference saved = preferences.saveAndFlush(preference);
    log.info("identity.preference.saved user={} key={}", LogSafe.id(userId), LogSafe.id(key));
    return view(saved);
  }

  @Override
  @Transactional
  public boolean remove(String userId, String key) {
    log.debug("identity.preference.remove.start user={} key={}", LogSafe.id(userId), LogSafe.id(key));
    requireKey(key);
    requireActiveUser(userId, "remove");
    Optional<UserPreference> existing = preferences.findByUserIdAndKeyAndDeletedAtIsNull(userId, key);
    existing.ifPresent(preference -> {
      preference.softDelete();
      preferences.saveAndFlush(preference);
    });
    log.info("identity.preference.removed user={} key={} existed={}", LogSafe.id(userId), LogSafe.id(key),
        existing.isPresent());
    return existing.isPresent();
  }

  private void requireActiveUser(String userId, String operation) {
    if (isBlank(userId) || !users.existsByIdAndDeletedAtIsNull(userId)) {
      log.info("identity.preference.rejected operation={} user={} reason=noActiveUser", operation, LogSafe.id(userId));
      throw new ResourceNotFoundException("User not found");
    }
  }

  private static void requireKey(String key) {
    if (isBlank(key) || key.length() > MAX_KEY_LENGTH) {
      log.info("identity.preference.rejected reason=invalidKey");
      throw new BadRequestException("key: must be 1 to " + MAX_KEY_LENGTH + " characters");
    }
  }

  private void requireJson(String value) {
    if (value == null) {
      log.info("identity.preference.rejected reason=missingValue");
      throw new BadRequestException("value: must be a JSON document");
    }
    try {
      JsonNode node = json.readTree(value);
      if (node == null || node.isMissingNode()) {
        log.info("identity.preference.rejected reason=emptyValue");
        throw new BadRequestException("value: must be a JSON document");
      }
    } catch (JacksonException exception) {
      log.info("identity.preference.rejected reason=invalidJson");
      throw new BadRequestException("value: must be a JSON document");
    }
  }

  private static UserPreferenceView view(UserPreference preference) {
    return new UserPreferenceView(preference.getKey(), preference.getValue(), preference.getUpdatedAt());
  }

  private static boolean isBlank(String value) {
    return value == null || value.isBlank();
  }
}
