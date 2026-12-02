package com.mnd.iam.domain.rbac.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.rbac.dto.InviteAcceptance;
import com.mnd.iam.domain.rbac.dto.InviteIssued;
import com.mnd.iam.domain.rbac.dto.InviteRequest;
import com.mnd.iam.domain.rbac.dto.InviteeSignIn;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import com.mnd.iam.testsupport.StubOidcProvider;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/**
 * E02-T04 (F14 = A, ADR-004 D6-D11): issuing invitations, and a brand-new invitee accepting inside the authorization
 * flow through real HTTP, with the refusal reasons, single acceptance under concurrency, and the logs.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "spring.datasource.hikari.maximum-pool-size=8")
@Import(PostgresTestConfiguration.class)
class InvitationPostgresTest {

  private static final String REDIRECT = "http://localhost:5173/callback";
  private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  private static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
  private static final String AUDIT = "audit.rbac.invite";
  private static final StubOidcProvider UPSTREAM = start();

  private static StubOidcProvider start() {
    try {
      return new StubOidcProvider("stub-client");
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  @DynamicPropertySource
  static void upstream(DynamicPropertyRegistry registry) {
    String registration = "spring.security.oauth2.client.registration.stub.";
    registry.add(registration + "client-id", () -> "stub-client");
    registry.add(registration + "client-secret", () -> "stub-secret");
    registry.add(registration + "scope", () -> "openid");
    registry.add(registration + "authorization-grant-type", () -> "authorization_code");
    registry.add(registration + "redirect-uri", () -> "{baseUrl}/login/oauth2/code/{registrationId}");
    registry.add("spring.security.oauth2.client.provider.stub.issuer-uri", UPSTREAM::issuer);
  }

  @AfterAll
  static void stop() {
    UPSTREAM.close();
  }

  @RegisterExtension final LogCapture logs = new LogCapture();

  @LocalServerPort int port;
  @Autowired InvitationContract invitations;
  @Autowired IdentityResolutionContract identities;
  @Autowired RegisteredClientRepository clients;
  @Autowired JdbcTemplate jdbc;
  @Autowired JsonMapper json;

  private String base() {
    return "http://localhost:" + port;
  }

  // ----- fixtures -----

  private String identity() {
    return identities.provisionFederatedIdentity("stub", "s-" + UUID.randomUUID(), IdentityProvenance.signIn("x")).authIdentityId();
  }

  private String role(String store, String... permissions) {
    String role = "role_" + UUID.randomUUID();
    jdbc.update("INSERT INTO store_role (id, store_id, code, name) VALUES (?, ?, ?, 'R')", role, store, "c-" + role);
    for (String permission : permissions) {
      jdbc.update("INSERT INTO store_role_permission (store_role_id, permission) VALUES (?, ?)", role, permission);
    }
    return role;
  }

  private void grant(String user, String role) {
    jdbc.update("INSERT INTO user_rbac_role (user_id, rbac_role_id, id) VALUES (?, ?, ?)", user, role, "g_" + UUID.randomUUID());
  }

  /** A store with an inviting actor and one invitable role. */
  private record Setup(String store, String actor, String invitedRole) {}

  private Setup setup() {
    String store = "store_" + UUID.randomUUID();
    String actor = identity();
    grant(actor, role(store, "store.roles.grant", "order.read", "catalog.read"));
    return new Setup(store, actor, role(store, "order.read"));
  }

  private static OffsetDateTime in(Duration duration) {
    return OffsetDateTime.now(ZoneOffset.UTC).plus(duration);
  }

  private static String email() {
    return "invitee-" + UUID.randomUUID() + "@example.test";
  }

  private InviteIssued invite(Setup setup, String email) {
    return invitations.issue(setup.actor(), new InviteRequest(email, List.of(setup.invitedRole()), in(Duration.ofDays(2))));
  }

  // ----- issuing -----

  @Test
  void anActorWithGrantIssuesAnInvitationAndOnlyTheDigestIsStored() {
    Setup setup = setup();
    String email = email();

    InviteIssued issued = invite(setup, email);

    assertThat(issued.token()).hasSizeGreaterThanOrEqualTo(43);
    assertThat(issued.toString()).doesNotContain(issued.token());
    assertThat(jdbc.queryForObject("SELECT token FROM invite WHERE id = ?", String.class, issued.inviteId()))
        .isNotEqualTo(issued.token()).doesNotContain(issued.token());
    assertThat(jdbc.queryForList("SELECT rbac_role_id FROM invite_rbac_role WHERE invite_id = ?", String.class,
        issued.inviteId())).containsExactly(setup.invitedRole());
    logs.assertLogged(Severity.NOTICE, AUDIT, "invite.issued invite=" + issued.inviteId());
    logs.assertNotContains(issued.token(), email);
  }

  @Test
  void issuingIsRefusedWithoutGrantBeyondTheActorsPermissionsAndForBadRoleSets() {
    Setup setup = setup();
    String outsider = identity();
    InviteRequest request = new InviteRequest(email(), List.of(setup.invitedRole()), in(Duration.ofDays(1)));

    assertThatThrownBy(() -> invitations.issue(outsider, request)).isInstanceOf(ForbiddenException.class);
    String big = role(setup.store(), "order.read", "payment.read");
    assertThatThrownBy(() -> invitations.issue(setup.actor(), new InviteRequest(email(), List.of(big), in(Duration.ofDays(1)))))
        .isInstanceOf(ForbiddenException.class);
    String otherStore = role("store_other_" + UUID.randomUUID(), "order.read");
    assertThatThrownBy(() -> invitations.issue(setup.actor(),
        new InviteRequest(email(), List.of(setup.invitedRole(), otherStore), in(Duration.ofDays(1)))))
        .isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> invitations.issue(setup.actor(),
        new InviteRequest(email(), List.of("role_missing"), in(Duration.ofDays(1))))).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> invitations.issue(setup.actor(),
        new InviteRequest(email(), List.of(setup.invitedRole()), in(Duration.ofDays(-1))))).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> invitations.issue(setup.actor(),
        new InviteRequest("not-an-email", List.of(setup.invitedRole()), in(Duration.ofDays(1))))).isInstanceOf(BadRequestException.class);
  }

  @Test
  void aPendingInvitationAndAnExistingProfileBlockANewOneButAnExpiredOneIsReplaced() {
    Setup setup = setup();
    String email = email();
    InviteIssued first = invite(setup, email);

    assertThatThrownBy(() -> invite(setup, email.toUpperCase())).isInstanceOf(ConflictException.class);
    jdbc.update("UPDATE invite SET expires_at = now() - interval '1 minute' WHERE id = ?", first.inviteId());
    InviteIssued second = invite(setup, email);

    assertThat(second.inviteId()).isNotEqualTo(first.inviteId());
    assertThat(jdbc.queryForObject("SELECT deleted_at IS NOT NULL FROM invite WHERE id = ?", Boolean.class, first.inviteId())).isTrue();
    String profileEmail = email();
    jdbc.update("INSERT INTO \"user\" (id, email) VALUES (?, ?)", identity(), profileEmail);
    assertThatThrownBy(() -> invite(setup, profileEmail)).isInstanceOf(ConflictException.class);
  }

  // ----- acceptance inside the authorization flow -----

  private String registerClient() {
    String clientId = "admin-" + UUID.randomUUID();
    clients.save(RegisteredClient.withId(UUID.randomUUID().toString())
        .clientId(clientId)
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
        .redirectUri(REDIRECT)
        .scope("openid")
        .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false).build())
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5))
            .refreshTokenTimeToLive(Duration.ofDays(7)).reuseRefreshTokens(false).build())
        .build());
    return clientId;
  }

  /** Starts the authorization request with the invitation and returns the location after the upstream callback. */
  private BrowserSession.Result flow(String clientId, String subject, String upstreamEmail, boolean verified, String inviteToken) {
    UPSTREAM.nextSubject(subject);
    UPSTREAM.nextEmail(upstreamEmail, verified, "Lan", "Nguyen");
    BrowserSession browser = new BrowserSession();
    browser.get(base() + "/oauth2/authorize?response_type=code&client_id=" + clientId + "&scope=openid&redirect_uri="
        + URLEncoder.encode(REDIRECT, StandardCharsets.UTF_8) + "&state=s1&code_challenge=" + CHALLENGE
        + "&code_challenge_method=S256" + (inviteToken == null ? "" : "&invite_token=" + inviteToken));
    HttpResponse<String> start = browser.get(base() + "/oauth2/authorization/stub");
    HttpResponse<String> upstream = browser.get(BrowserSession.location(start));
    HttpResponse<String> callback = browser.get(BrowserSession.location(upstream));
    return new BrowserSession.Result(browser, callback);
  }

  private String refusalCode(BrowserSession.Result result) {
    String location = BrowserSession.location(result.callback());
    assertThat(URI.create(location).getPath()).isEqualTo("/login");
    String query = URI.create(location).getRawQuery();
    assertThat(query).startsWith("error=");
    return query.substring("error=".length());
  }

  private Map<String, Object> tokens(String clientId, BrowserSession.Result result) {
    HttpResponse<String> resumed = result.browser().get(BrowserSession.location(result.callback()));
    String redirect = BrowserSession.location(resumed);
    assertThat(redirect).startsWith(REDIRECT + "?code=");
    String code = Arrays.stream(URI.create(redirect).getRawQuery().split("&")).filter(p -> p.startsWith("code=")).findFirst()
        .orElseThrow().substring(5);
    HttpResponse<String> response = BrowserSession.postForm(base() + "/oauth2/token", "grant_type=authorization_code"
        + "&client_id=" + clientId + "&code=" + code + "&redirect_uri=" + URLEncoder.encode(REDIRECT, StandardCharsets.UTF_8)
        + "&code_verifier=" + VERIFIER);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    return json.readValue(response.body(), new TypeReference<>() {});
  }

  private int identitiesFor(String subject) {
    return jdbc.queryForObject("SELECT count(*) FROM provider_identity WHERE entity_id = ? AND provider = 'stub'", Integer.class, subject);
  }

  @Test
  void aBrandNewInviteeSignsUpAndAcceptsInOneStepAndGetsTokensForTheStore() throws Exception {
    Setup setup = setup();
    String email = email();
    InviteIssued issued = invite(setup, email);
    String subject = "new-subject-" + UUID.randomUUID();
    String clientId = registerClient();

    BrowserSession.Result result = flow(clientId, subject, email.toUpperCase(), true, issued.token());
    Map<String, Object> tokens = tokens(clientId, result);

    JWTClaimsSet claims = SignedJWT.parse((String) tokens.get("access_token")).getJWTClaimsSet();
    assertThat(identitiesFor(subject)).isEqualTo(1);
    String id = claims.getSubject();
    assertThat(claims.getStringClaim("store_id")).isEqualTo(setup.store());
    assertThat(claims.getStringListClaim("store_permissions")).containsExactly("order.read");
    assertThat(jdbc.queryForMap("SELECT email, first_name, last_name FROM \"user\" WHERE id = ?", id))
        .containsEntry("email", email).containsEntry("first_name", "Lan").containsEntry("last_name", "Nguyen");
    assertThat(jdbc.queryForObject("SELECT app_metadata ->> 'provisionedVia' FROM auth_identity WHERE id = ?", String.class, id))
        .isEqualTo("invite");
    assertThat(jdbc.queryForMap("SELECT accepted, deleted_at IS NOT NULL AS gone FROM invite WHERE id = ?", issued.inviteId()))
        .containsEntry("accepted", true).containsEntry("gone", true);
    logs.assertLogged(Severity.NOTICE, AUDIT, "invite.accepted invite=" + issued.inviteId() + " identity=" + id + " identityCreated=true");
    logs.assertNotContains(issued.token(), email, subject);

    // The same link cannot be used again, by anyone.
    BrowserSession.Result again = flow(clientId, "another-" + UUID.randomUUID(), email, true, issued.token());
    assertThat(refusalCode(again)).isEqualTo("invite_already_used");
    assertThat(again.browser().get(BrowserSession.location(again.callback())).body()).contains("already used");
  }

  @Test
  void aSignInWithoutAnInvitationStillDoesNotCreateAStaffIdentity() {
    String subject = "plain-" + UUID.randomUUID();

    BrowserSession.Result result = flow(registerClient(), subject, email(), true, null);

    assertThat(BrowserSession.location(result.callback())).endsWith("/login?error");
    assertThat(identitiesFor(subject)).isZero();
  }

  @Test
  void everyRefusalSaysWhyAndCreatesNothing() {
    Setup setup = setup();
    String clientId = registerClient();

    // unknown token
    String unknown = "u-" + UUID.randomUUID();
    assertThat(refusalCode(flow(clientId, unknown, email(), true, "not-a-real-token"))).isEqualTo("invite_unknown");
    assertThat(identitiesFor(unknown)).isZero();

    // expired
    String expiredEmail = email();
    InviteIssued expired = invite(setup, expiredEmail);
    jdbc.update("UPDATE invite SET expires_at = now() - interval '1 minute' WHERE id = ?", expired.inviteId());
    String s2 = "e-" + UUID.randomUUID();
    assertThat(refusalCode(flow(clientId, s2, expiredEmail, true, expired.token()))).isEqualTo("invite_expired");
    assertThat(identitiesFor(s2)).isZero();

    // replaced = revoked
    String replacedEmail = email();
    InviteIssued old = invite(setup, replacedEmail);
    jdbc.update("UPDATE invite SET expires_at = now() - interval '1 minute' WHERE id = ?", old.inviteId());
    invite(setup, replacedEmail);
    String s3 = "r-" + UUID.randomUUID();
    assertThat(refusalCode(flow(clientId, s3, replacedEmail, true, old.token()))).isEqualTo("invite_revoked");
    assertThat(identitiesFor(s3)).isZero();

    // email mismatch, unverified, none
    InviteIssued live = invite(setup, email());
    String s4 = "m-" + UUID.randomUUID();
    assertThat(refusalCode(flow(clientId, s4, email(), true, live.token()))).isEqualTo("invite_email_mismatch");
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.rbac.service.InvitationService", "invite.accept.rejected reason=invite_email_mismatch");
    assertThat(refusalCode(flow(clientId, s4, "x@example.test", false, live.token()))).isEqualTo("invite_email_unverified");
    assertThat(refusalCode(flow(clientId, s4, null, false, live.token()))).isEqualTo("invite_email_unverified");
    assertThat(identitiesFor(s4)).isZero();
    assertThat(jdbc.queryForObject("SELECT accepted FROM invite WHERE id = ?", Boolean.class, live.inviteId())).isFalse();

    // invited role deleted meanwhile
    String goneEmail = email();
    InviteIssued gone = invite(setup, goneEmail);
    jdbc.update("UPDATE store_role SET deleted_at = now() WHERE id = ?", setup.invitedRole());
    String s5 = "g-" + UUID.randomUUID();
    assertThat(refusalCode(flow(clientId, s5, goneEmail, true, gone.token()))).isEqualTo("invite_roles_gone");
    assertThat(identitiesFor(s5)).isZero();
    logs.assertNotContains(gone.token(), live.token(), expired.token());
  }

  @Test
  void anExistingIdentityAcceptsForItselfAndADeactivatedOneIsRefused() throws Exception {
    Setup setup = setup();
    String clientId = registerClient();
    String subject = "known-" + UUID.randomUUID();
    String known = identities.provisionFederatedIdentity("stub", subject, IdentityProvenance.signIn("x")).authIdentityId();
    String email = email();
    InviteIssued issued = invite(setup, email);

    Map<String, Object> tokens = tokens(clientId, flow(clientId, subject, email, true, issued.token()));

    assertThat(SignedJWT.parse((String) tokens.get("access_token")).getJWTClaimsSet().getSubject()).isEqualTo(known);
    assertThat(jdbc.queryForObject("SELECT count(*) FROM user_rbac_role WHERE user_id = ? AND rbac_role_id = ? AND deleted_at IS NULL",
        Integer.class, known, setup.invitedRole())).isEqualTo(1);
    logs.assertLogged(Severity.NOTICE, AUDIT, "invite.accepted invite=" + issued.inviteId() + " identity=" + known + " identityCreated=false");

    String deactivatedSubject = "off-" + UUID.randomUUID();
    identities.provisionFederatedIdentity("stub", deactivatedSubject, IdentityProvenance.signIn("x"));
    jdbc.update("UPDATE provider_identity SET deleted_at = now() WHERE entity_id = ? AND provider = 'stub'", deactivatedSubject);
    String otherEmail = email();
    InviteIssued other = invite(setup, otherEmail);
    assertThat(refusalCode(flow(clientId, deactivatedSubject, otherEmail, true, other.token()))).isEqualTo("invite_identity_deactivated");
    assertThat(jdbc.queryForObject("SELECT accepted FROM invite WHERE id = ?", Boolean.class, other.inviteId())).isFalse();
  }

  @Test
  void twoSimultaneousAcceptancesOfOneInvitationYieldOneIdentity() throws Exception {
    Setup setup = setup();
    String email = email();
    InviteIssued issued = invite(setup, email);
    ExecutorService pool = Executors.newFixedThreadPool(2);
    CountDownLatch start = new CountDownLatch(1);
    try {
      List<Future<Object>> futures = new java.util.ArrayList<>();
      for (int i = 0; i < 2; i++) {
        String subject = "race-" + i + "-" + UUID.randomUUID();
        Callable<Object> call = () -> {
          start.await();
          try {
            return invitations.acceptDuringSignIn(new InviteeSignIn("stub", subject, "x", email, true, null, null), issued.token());
          } catch (InviteRefusedException refused) {
            return refused;
          }
        };
        futures.add(pool.submit(call));
      }
      start.countDown();
      long accepted = 0;
      long refused = 0;
      for (Future<Object> future : futures) {
        Object outcome = future.get();
        if (outcome instanceof InviteAcceptance) {
          accepted++;
        } else if (outcome instanceof InviteRefusedException e && e.reason() == InviteRefusedException.Reason.ALREADY_USED) {
          refused++;
        }
      }
      assertThat(accepted).isEqualTo(1);
      assertThat(refused).isEqualTo(1);
      assertThat(jdbc.queryForObject("SELECT count(*) FROM \"user\" WHERE lower(email) = ?", Integer.class, email)).isEqualTo(1);
    } finally {
      pool.shutdownNow();
    }
  }
}
