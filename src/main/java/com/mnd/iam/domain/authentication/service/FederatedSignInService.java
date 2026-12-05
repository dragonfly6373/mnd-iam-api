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
import com.mnd.iam.domain.authentication.dto.InviteContext;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.rbac.dto.InviteAcceptance;
import com.mnd.iam.domain.rbac.dto.InviteeSignIn;
import com.mnd.iam.domain.rbac.service.InvitationContract;
import com.mnd.iam.domain.rbac.service.InviteRefusedException;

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
  private final InvitationContract invitations;
  private final boolean selfRegistration;
  private final ClientSelfRegistrationPolicy clientPolicy;
  private final Clock clock;

  @Autowired
  public FederatedSignInService(IdentityResolutionContract identities, InvitationContract invitations,
      ClientSelfRegistrationPolicy clientPolicy,
      @Value("${iam.self-registration.enabled:false}") boolean selfRegistration) {
    this(identities, invitations, clientPolicy, selfRegistration, Clock.systemUTC());
  }

  FederatedSignInService(IdentityResolutionContract identities, InvitationContract invitations,
      ClientSelfRegistrationPolicy clientPolicy, boolean selfRegistration, Clock clock) {
    this.clientPolicy = clientPolicy;
    this.identities = identities;
    this.invitations = invitations;
    this.selfRegistration = selfRegistration;
    this.clock = clock;
  }

  /**
   * Signs in (or, where allowed, registers) the subject. With an invitation (ADR-004 D6-D8): the invitation is accepted in the
   * same step, creating the identity of a new subject; without a valid one an unknown subject is still refused.
   */
  public OidcUser signIn(String provider, String subject, String issuer, InviteContext invite, String clientId) {
    String shownProvider = LogSafe.id(provider);
    log.debug("auth.login.resolve provider={}", shownProvider);
    if (provider == null || provider.isBlank() || subject == null || subject.isBlank()) {
      throw refuse(shownProvider, Reason.INVALID_SUBJECT);
    }
    if (invite != null) {
      return signInWithInvite(provider, subject, issuer, invite);
    }
    Optional<VerifiedIdentity> existing = identities.resolveVerifiedIdentity(provider, subject);
    if (existing.isPresent()) {
      if (selfRegistration && clientPolicy.allows(clientId)) {
        // Buyer clients: repair an identity that has no live account holder (also one made before holders existed).
        identities.ensureAccountHolder(provider, subject);
      }
      return succeeded(existing.get().authIdentityId(), provider, false);
    }
    if (!selfRegistration) {
      throw refuse(shownProvider, Reason.UNKNOWN_IDENTITY);
    }
    if (!clientPolicy.allows(clientId)) {
      // The master switch is on, but this client (or none known) is invitation or provisioning only.
      audit.warn("auth.login.failed provider={} reason={} detail=clientNotAllowedToRegister clientId={}", shownProvider,
          Reason.UNKNOWN_IDENTITY.logValue(), LogSafe.id(clientId));
      throw new SignInRefusedException(Reason.UNKNOWN_IDENTITY);
    }
    try {
      ProvisionedIdentity created = identities.provisionSelfRegisteredIdentity(provider, subject,
          IdentityProvenance.signIn(issuer));
      return succeeded(created.authIdentityId(), provider, created.created());
    } catch (ConflictException e) {
      // A deactivated identity (never revived) or a concurrent first sign-in of the same subject.
      boolean deactivated = e.getMessage() != null && e.getMessage().contains("deactivated");
      throw refuse(shownProvider, deactivated ? Reason.DEACTIVATED : Reason.CONFLICT);
    }
  }

  private OidcUser signInWithInvite(String provider, String subject, String issuer, InviteContext invite) {
    try {
      InviteAcceptance accepted = invitations.acceptDuringSignIn(new InviteeSignIn(provider, subject, issuer,
          invite.email(), invite.emailVerified(), invite.givenName(), invite.familyName()), invite.token());
      return succeeded(accepted.authIdentityId(), provider, accepted.identityCreated());
    } catch (InviteRefusedException refused) {
      audit.warn("auth.login.failed provider={} reason={} code={}", LogSafe.id(provider), Reason.INVITE_REFUSED.logValue(),
          refused.reason().code());
      throw new SignInRefusedException(Reason.INVITE_REFUSED, refused.reason().code());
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
