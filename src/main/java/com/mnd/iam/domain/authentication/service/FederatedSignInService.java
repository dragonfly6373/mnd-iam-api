package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.authentication.dto.SignedInIdentity;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import com.mnd.iam.domain.authentication.service.SignInRefusedException.Reason;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.dto.ProvisionedIdentity;
import com.mnd.iam.domain.identity.dto.VerifiedIdentity;
import java.time.Clock;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;

/**
 * Turns an upstream-verified subject into this service's identity (E03-T03, plan P2): an exact
 * {@code (provider, subject)} match only, never by email or name. An unknown subject is refused
 * unless {@code iam.self-registration.enabled} is true (then the identity is provisioned); a
 * deactivated identity is never revived.
 *
 * <p>Logging: {@code DEBUG} on entry; {@code NOTICE} on {@code audit.authentication.login} for a
 * sign-in; {@code WARNING} for a refusal (authentication failure). The subject is never logged; the
 * identity id and the provider's registration id are.
 */
@Service
public class FederatedSignInService {

  private static final Logger log = LoggerFactory.getLogger(FederatedSignInService.class);
  private static final Logger audit = AuditLoggers.get("authentication", "login");

  private final IdentityResolutionContract identities;
  private final boolean selfRegistration;
  private final Clock clock;

  @Autowired
  public FederatedSignInService(IdentityResolutionContract identities,
      @Value("${iam.self-registration.enabled:false}") boolean selfRegistration) {
    this(identities, selfRegistration, Clock.systemUTC());
  }

  FederatedSignInService(IdentityResolutionContract identities, boolean selfRegistration, Clock clock) {
    this.identities = identities;
    this.selfRegistration = selfRegistration;
    this.clock = clock;
  }

  /**
   * @param provider the registration id of the upstream (stored as {@code provider_identity.provider})
   * @param subject the upstream's stable subject (never logged)
   * @param issuer the upstream issuer, recorded as provenance when an identity is created
   * @throws SignInRefusedException when the sign-in is refused
   */
  public OidcUser signIn(String provider, String subject, String issuer) {
    String shownProvider = LogSafe.id(provider);
    log.debug("auth.login.resolve provider={}", shownProvider);
    if (provider == null || provider.isBlank() || subject == null || subject.isBlank()) {
      throw refuse(shownProvider, Reason.INVALID_SUBJECT);
    }
    Optional<VerifiedIdentity> existing = identities.resolveVerifiedIdentity(provider, subject);
    if (existing.isPresent()) {
      return succeeded(existing.get().authIdentityId(), provider, false);
    }
    if (!selfRegistration) {
      throw refuse(shownProvider, Reason.UNKNOWN_IDENTITY);
    }
    try {
      ProvisionedIdentity created = identities.provisionFederatedIdentity(provider, subject,
          IdentityProvenance.signIn(issuer));
      return succeeded(created.authIdentityId(), provider, created.created());
    } catch (ConflictException e) {
      // A deactivated identity (never revived) or a concurrent first sign-in of the same subject.
      boolean deactivated = e.getMessage() != null && e.getMessage().contains("deactivated");
      throw refuse(shownProvider, deactivated ? Reason.DEACTIVATED : Reason.CONFLICT);
    }
  }

  private OidcUser succeeded(String authIdentityId, String provider, boolean created) {
    audit.info("auth.login.succeeded provider={} authIdentity={} created={}", LogSafe.id(provider), authIdentityId,
        created);
    return SignedInIdentity.of(authIdentityId, provider, clock.instant());
  }

  private SignInRefusedException refuse(String provider, Reason reason) {
    audit.warn("auth.login.failed provider={} reason={}", provider, reason.logValue());
    return new SignInRefusedException(reason);
  }
}
