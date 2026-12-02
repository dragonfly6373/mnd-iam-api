package com.mnd.iam.domain.rbac.repository;

import com.mnd.iam.domain.rbac.model.Invite;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface InviteRepository extends JpaRepository<Invite, String> {

  /** The invite of a token digest, active or not, locked: acceptance is single under concurrency and can say why a token fails. */
  @Lock(LockModeType.PESSIMISTIC_WRITE)
  @Query("select invite from Invite invite where invite.token = :digest")
  Optional<Invite> findByTokenForUpdate(@Param("digest") String digest);

  @Query("select invite from Invite invite where lower(invite.email) = lower(:email) and invite.deletedAt is null")
  Optional<Invite> findActiveByEmailIgnoreCase(@Param("email") String email);
}
