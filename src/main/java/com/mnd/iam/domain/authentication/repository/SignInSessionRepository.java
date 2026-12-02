package com.mnd.iam.domain.authentication.repository;

import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.stereotype.Repository;

/** Sign-in sessions in Spring Session's tables (V010), looked up by the session principal, which is the identity id. */
@Repository
public class SignInSessionRepository {

  private final JdbcOperations jdbc;

  SignInSessionRepository(JdbcOperations jdbc) {
    this.jdbc = jdbc;
  }

  /** Deletes every session of the identity (attributes go by cascade); returns how many. */
  public int deleteByPrincipal(String authIdentityId) {
    return jdbc.update("DELETE FROM spring_session WHERE principal_name = ?", authIdentityId);
  }
}
