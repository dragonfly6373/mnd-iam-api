package com.mnd.iam.domain.identity.repository;

import com.mnd.iam.common.persistence.SoftDeleteRepository;
import com.mnd.iam.domain.identity.model.User;
import java.util.List;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface UserRepository extends SoftDeleteRepository<User, String> {

  /** Every active user whose email matches ignoring case; the index is case-sensitive, so several may. */
  @Query("select user.id from User user where lower(user.email) = lower(:email) and user.deletedAt is null order by user.id")
  List<String> findActiveIdsByEmailIgnoreCase(@Param("email") String email);

  boolean existsByIdAndDeletedAtIsNull(String id);

  boolean existsByIdAndDeletedAtIsNotNull(String id);
}
