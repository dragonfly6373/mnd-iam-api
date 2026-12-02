package com.mnd.iam.domain.sso.service;

import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.authentication.service.SignInSessionContract;
import com.mnd.iam.domain.sso.dto.RevocationReason;
import com.mnd.iam.domain.sso.dto.RevocationResult;
import com.mnd.iam.domain.sso.repository.TokenRevocationRepository;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
class TokenRevocationService implements TokenRevocationContract {

  private static final Logger log = LoggerFactory.getLogger(TokenRevocationService.class);
  private static final Logger audit = AuditLoggers.get("sso", "token");

  private final TokenRevocationRepository repository;
  private final SignInSessionContract sessions;
  private final Clock clock;

  TokenRevocationService(TokenRevocationRepository repository, SignInSessionContract sessions) {
    this.repository = repository;
    this.sessions = sessions;
    this.clock = Clock.systemUTC();
  }

  @Override
  @Transactional
  public RevocationResult revokeAllForIdentity(String authIdentityId, RevocationReason reason) {
    log.debug("sso.revocation.all.start identity={} reason={}", LogSafe.id(authIdentityId), reason);
    // Token timestamps have second precision; a cutoff at the next second also covers a token issued this second.
    Instant cutoff = clock.instant().truncatedTo(ChronoUnit.SECONDS).plusSeconds(1);
    int authorizations = repository.deleteAuthorizations(authIdentityId);
    repository.raiseCutoff(authIdentityId, cutoff, reason.name());
    int ended = sessions.endAllSessions(authIdentityId);
    audit.info("sso.tokens.revoked identity={} reason={} authorizations={} sessions={}", LogSafe.id(authIdentityId),
        reason, authorizations, ended);
    return new RevocationResult(authorizations, ended);
  }

  @Override
  @Transactional
  public int revokeClientAuthorizations(String authIdentityId, String clientId, RevocationReason reason) {
    log.debug("sso.revocation.client.start identity={} client={}", LogSafe.id(authIdentityId), LogSafe.id(clientId));
    int removed = repository.deleteAuthorizations(authIdentityId, clientId);
    audit.info("sso.tokens.client_revoked identity={} client={} reason={} authorizations={}", LogSafe.id(authIdentityId),
        LogSafe.id(clientId), reason, removed);
    return removed;
  }

  @Override
  public boolean isAccessTokenRevoked(String authIdentityId, Instant issuedAt) {
    boolean revoked = repository.cutoff(authIdentityId).map(cutoff -> issuedAt.isBefore(cutoff)).orElse(false);
    log.debug("sso.revocation.check identity={} revoked={}", LogSafe.id(authIdentityId), revoked);
    return revoked;
  }
}
