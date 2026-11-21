package com.mnd.iam.domain.identity.repository;

import com.mnd.iam.common.persistence.SoftDeleteRepository;
import com.mnd.iam.domain.identity.model.UserPreference;
import java.util.List;
import java.util.Optional;

public interface UserPreferenceRepository extends SoftDeleteRepository<UserPreference, String> {

  List<UserPreference> findAllByUserIdAndDeletedAtIsNullOrderByKey(String userId);

  Optional<UserPreference> findByUserIdAndKeyAndDeletedAtIsNull(String userId, String key);
}
