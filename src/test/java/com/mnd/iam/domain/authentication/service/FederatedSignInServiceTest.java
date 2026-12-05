package com.mnd.iam.domain.authentication.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.authentication.dto.SignedInIdentity;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import com.mnd.iam.domain.authentication.service.SignInRefusedException.Reason;
import com.mnd.iam.domain.identity.dto.ProvisionedIdentity;
import com.mnd.iam.domain.identity.dto.VerifiedIdentity;
import com.mnd.iam.domain.authentication.dto.InviteContext;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.rbac.dto.InviteAcceptance;
import com.mnd.iam.domain.rbac.service.InvitationContract;
import com.mnd.iam.domain.rbac.service.InviteRefusedException;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.MutableClock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

/** E03-T03, plan P2: exact (provider, subject) matching, the self-registration flag, and the logs. */
class FederatedSignInServiceTest {

  private static final String AUDIT = "audit.authentication.login";
  private static final String SUBJECT = "upstream-subject-123";

  @RegisterExtension final LogCapture logs = new LogCapture();

  private final IdentityResolutionContract identities = mock(IdentityResolutionContract.class);
  private final MutableClock clock = new MutableClock(Instant.parse("2026-12-02T08:00:00Z"));

  private final InvitationContract invitations = mock(InvitationContract.class);

  private static final String BUYER = "buyer-web";
  private static final String ADMIN = "admin-web";

  private FederatedSignInService service(boolean selfRegistration) {
    return new FederatedSignInService(identities, invitations, BUYER::equals, selfRegistration, clock);
  }

  @Test
  void anInvitationCreatesTheIdentityInOneStepAndNeverTheSubjectIsLogged() {
    InviteContext invite = new InviteContext("raw-invite-token", "lan@example.test", true, "Lan", "Nguyen");
    when(invitations.acceptDuringSignIn(any(), eq("raw-invite-token")))
        .thenReturn(new InviteAcceptance("ai-9", List.of("role-1"), true));

    OidcUser identity = service(false).signIn("google", SUBJECT, "https://accounts.google.com", invite, ADMIN);

    assertThat(identity.getName()).isEqualTo("ai-9");
    logs.assertLogged(Severity.NOTICE, AUDIT, "auth.login.succeeded provider=google authIdentity=ai-9 created=true");
    logs.assertNotContains(SUBJECT, "raw-invite-token", "lan@example.test");
    verify(identities, never()).resolveVerifiedIdentity(any(), any());
  }

  @Test
  void aRefusedInvitationRefusesTheSignInWithItsPublicReasonAndAWarning() {
    InviteContext invite = new InviteContext("raw-invite-token", "lan@example.test", true, null, null);
    when(invitations.acceptDuringSignIn(any(), any())).thenThrow(new InviteRefusedException(InviteRefusedException.Reason.EXPIRED));

    assertThatThrownBy(() -> service(true).signIn("google", SUBJECT, null, invite, ADMIN))
        .isInstanceOfSatisfying(SignInRefusedException.class, e -> {
          assertThat(e.reason()).isEqualTo(Reason.INVITE_REFUSED);
          assertThat(e.publicCode()).isEqualTo("invite_expired");
        });
    logs.assertLogged(Severity.WARNING, AUDIT, "auth.login.failed provider=google reason=inviteRefused code=invite_expired");
    logs.assertNotContains(SUBJECT, "raw-invite-token");
    // Even with self-registration on, a refused invitation does not fall back to creating an identity.
    verify(identities, never()).provisionSelfRegisteredIdentity(any(), any(), any());
  }

  @Test
  void aKnownSubjectSignsInAndIsAuditedWithoutTheSubject() {
    when(identities.resolveVerifiedIdentity("google", SUBJECT))
        .thenReturn(Optional.of(new VerifiedIdentity("pi-1", "ai-1", "google")));
    OidcUser identity = service(false).signIn("google", SUBJECT, "https://accounts.google.com", null, BUYER);
    assertThat(identity.getName()).isEqualTo("ai-1");
    assertThat(SignedInIdentity.provider(identity)).isEqualTo("google");
    assertThat(SignedInIdentity.signedInAt(identity)).isEqualTo(clock.instant());
    assertThat(identity.getClaims()).containsOnlyKeys("sub", "iam_provider", "auth_time");
    logs.assertLogged(Severity.NOTICE, AUDIT, "auth.login.succeeded provider=google authIdentity=ai-1 created=false");
    logs.assertNotContains(SUBJECT);
    verify(identities, never()).provisionSelfRegisteredIdentity(any(), any(), any());
  }

  @Test
  void anUnknownSubjectIsRefusedByDefaultWithAWarning() {
    when(identities.resolveVerifiedIdentity("google", SUBJECT)).thenReturn(Optional.empty());
    assertThatThrownBy(() -> service(false).signIn("google", SUBJECT, "https://accounts.google.com", null, BUYER))
        .isInstanceOfSatisfying(SignInRefusedException.class, e -> assertThat(e.reason()).isEqualTo(Reason.UNKNOWN_IDENTITY));
    logs.assertLogged(Severity.WARNING, AUDIT, "auth.login.failed provider=google reason=unknownIdentity");
    logs.assertNotContains(SUBJECT);
    verify(identities, never()).provisionSelfRegisteredIdentity(any(), any(), any());
  }

  @Test
  void anUnknownSubjectIsProvisionedWhenSelfRegistrationIsOn() {
    when(identities.resolveVerifiedIdentity("google", SUBJECT)).thenReturn(Optional.empty());
    when(identities.provisionSelfRegisteredIdentity(eq("google"), eq(SUBJECT), any()))
        .thenReturn(new ProvisionedIdentity("ai-2", "pi-2", "google", true));
    OidcUser identity = service(true).signIn("google", SUBJECT, "https://accounts.google.com", null, BUYER);
    assertThat(SignedInIdentity.authIdentityId(identity)).isEqualTo("ai-2");
    logs.assertLogged(Severity.NOTICE, AUDIT, "auth.login.succeeded provider=google authIdentity=ai-2 created=true");
  }

  @Test
  void aKnownPersonThroughABuyerClientGetsAMissingAccountHolderEnsured() {
    when(identities.resolveVerifiedIdentity("google", SUBJECT))
        .thenReturn(Optional.of(new VerifiedIdentity("pi-1", "ai-1", "google")));
    service(true).signIn("google", SUBJECT, null, null, BUYER);
    verify(identities).ensureAccountHolder("google", SUBJECT);
  }

  @Test
  void aKnownPersonThroughAnotherClientOrWithTheMasterSwitchOffGetsNoHolder() {
    when(identities.resolveVerifiedIdentity("google", SUBJECT))
        .thenReturn(Optional.of(new VerifiedIdentity("pi-1", "ai-1", "google")));
    service(true).signIn("google", SUBJECT, null, null, ADMIN);
    service(false).signIn("google", SUBJECT, null, null, BUYER);
    verify(identities, never()).ensureAccountHolder(any(), any());
  }

  @Test
  void aClientWithoutSelfRegistrationRefusesAnUnknownSubjectEvenWithTheMasterSwitchOn() {
    when(identities.resolveVerifiedIdentity("google", SUBJECT)).thenReturn(Optional.empty());
    assertThatThrownBy(() -> service(true).signIn("google", SUBJECT, "https://accounts.google.com", null, ADMIN))
        .isInstanceOfSatisfying(SignInRefusedException.class, e -> assertThat(e.reason()).isEqualTo(Reason.UNKNOWN_IDENTITY));
    logs.assertLogged(Severity.WARNING, AUDIT,
        "auth.login.failed provider=google reason=unknownIdentity detail=clientNotAllowedToRegister clientId=admin-web");
    logs.assertNotContains(SUBJECT);
    verify(identities, never()).provisionSelfRegisteredIdentity(any(), any(), any());
  }

  @Test
  void noKnownClientRefusesAnUnknownSubject() {
    when(identities.resolveVerifiedIdentity("google", SUBJECT)).thenReturn(Optional.empty());
    assertThatThrownBy(() -> service(true).signIn("google", SUBJECT, null, null, null))
        .isInstanceOf(SignInRefusedException.class);
    verify(identities, never()).provisionSelfRegisteredIdentity(any(), any(), any());
  }

  @Test
  void anExistingPersonSignsInThroughAClientThatDoesNotAllowRegistration() {
    when(identities.resolveVerifiedIdentity("google", SUBJECT))
        .thenReturn(Optional.of(new VerifiedIdentity("pi-1", "ai-1", "google")));
    assertThat(service(true).signIn("google", SUBJECT, null, null, ADMIN).getName()).isEqualTo("ai-1");
    verify(identities, never()).provisionSelfRegisteredIdentity(any(), any(), any());
  }

  @Test
  void theMasterSwitchOffRefusesEvenAClientThatAllowsRegistration() {
    when(identities.resolveVerifiedIdentity("google", SUBJECT)).thenReturn(Optional.empty());
    assertThatThrownBy(() -> service(false).signIn("google", SUBJECT, null, null, BUYER))
        .isInstanceOf(SignInRefusedException.class);
    verify(identities, never()).provisionSelfRegisteredIdentity(any(), any(), any());
  }

  @Test
  void aDeactivatedIdentityIsRefusedAndNeverRevived() {
    when(identities.resolveVerifiedIdentity("google", SUBJECT)).thenReturn(Optional.empty());
    when(identities.provisionSelfRegisteredIdentity(eq("google"), eq(SUBJECT), any()))
        .thenThrow(new ConflictException("This identity has been deactivated"));
    assertThatThrownBy(() -> service(true).signIn("google", SUBJECT, null, null, BUYER))
        .isInstanceOfSatisfying(SignInRefusedException.class, e -> assertThat(e.reason()).isEqualTo(Reason.DEACTIVATED));
    logs.assertLogged(Severity.WARNING, AUDIT, "auth.login.failed provider=google reason=deactivated");
  }

  @Test
  void aConcurrentFirstSignInIsAConflictNotAnError() {
    when(identities.resolveVerifiedIdentity("google", SUBJECT)).thenReturn(Optional.empty());
    when(identities.provisionSelfRegisteredIdentity(eq("google"), eq(SUBJECT), any()))
        .thenThrow(new ConflictException("This identity is already being provisioned"));
    assertThatThrownBy(() -> service(true).signIn("google", SUBJECT, null, null, BUYER))
        .isInstanceOfSatisfying(SignInRefusedException.class, e -> assertThat(e.reason()).isEqualTo(Reason.CONFLICT));
    logs.assertLogged(Severity.WARNING, AUDIT, "auth.login.failed provider=google reason=concurrentProvisioning");
  }

  @Test
  void aBlankSubjectOrProviderIsRefusedWithoutAnyLookup() {
    assertThatThrownBy(() -> service(true).signIn("google", " ", null, null, BUYER)).isInstanceOf(SignInRefusedException.class);
    assertThatThrownBy(() -> service(true).signIn(null, SUBJECT, null, null, BUYER)).isInstanceOf(SignInRefusedException.class);
    verify(identities, never()).resolveVerifiedIdentity(any(), any());
    logs.assertLogged(Severity.WARNING, AUDIT, "auth.login.failed provider=null reason=invalidSubject");
  }

  @Test
  void aProviderNameCannotForgeLogLines() {
    when(identities.resolveVerifiedIdentity(any(), any())).thenReturn(Optional.empty());
    assertThatThrownBy(() -> service(false).signIn("google\n forged", SUBJECT, null, null, BUYER))
        .isInstanceOf(SignInRefusedException.class);
    logs.assertNotContains(" ");
  }
}
