package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.authentication.repository.SignInSessionRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
class SignInSessionService implements SignInSessionContract {

  private static final Logger log = LoggerFactory.getLogger(SignInSessionService.class);

  private final SignInSessionRepository sessions;

  SignInSessionService(SignInSessionRepository sessions) {
    this.sessions = sessions;
  }

  @Override
  public int endAllSessions(String authIdentityId) {
    log.debug("authentication.sessions.endAll.start identity={}", LogSafe.id(authIdentityId));
    int ended = sessions.deleteByPrincipal(authIdentityId);
    log.info("authentication.sessions.endAll identity={} ended={}", LogSafe.id(authIdentityId), ended);
    return ended;
  }
}
