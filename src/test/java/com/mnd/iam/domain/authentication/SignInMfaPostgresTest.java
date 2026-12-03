package com.mnd.iam.domain.authentication;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.mfa.dto.RecoveryCodes;
import com.mnd.iam.domain.mfa.dto.TotpEnrollment;
import com.mnd.iam.domain.mfa.service.TotpTestCodes;
import com.mnd.iam.domain.mfa.service.TotpContract;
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
import java.util.Arrays;
import java.util.Map;
import java.util.UUID;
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
 * E04-T01 OD3-A (ADR-004 D1–D4): the MFA step in the authorization flow, through real HTTP. A person with an enabled
 * factor gets no authorization code before a TOTP or recovery code; the tokens then carry {@code amr} and {@code acr}
 * and only then platform permissions.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class SignInMfaPostgresTest {

  private static final String REDIRECT = "http://localhost:5173/callback";
  private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  private static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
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
  @Autowired RegisteredClientRepository clients;
  @Autowired IdentityResolutionContract identities;
  @Autowired TotpContract totp;
  @Autowired JdbcTemplate jdbc;
  @Autowired com.mnd.iam.domain.mfa.service.DevOtpSink sink;
  @Autowired JsonMapper json;

  private String base() {
    return "http://localhost:" + port;
  }

  private record Person(String subject, String id, String secret, RecoveryCodes recovery) {}

  private Person person(boolean withFactor) {
    String subject = "subject-" + UUID.randomUUID();
    String id = identities.provisionFederatedIdentity("stub", subject, IdentityProvenance.signIn(UPSTREAM.issuer()))
        .authIdentityId();
    if (!withFactor) {
      return new Person(subject, id, null, null);
    }
    TotpEnrollment enrollment = totp.enroll(id);
    RecoveryCodes codes = totp.confirmEnrollment(id, enrollment.factorId(), code(enrollment.secret(), 0));
    return new Person(subject, id, enrollment.secret(), codes);
  }

  private static String code(String secret, long offsetSteps) {
    return TotpTestCodes.code(secret, offsetSteps);
  }

  private void platformRole(Person person) {
    jdbc.update("INSERT INTO \"user\" (id, email) VALUES (?, ?)", person.id(), person.id() + "@example.test");
    String role = "prole_" + UUID.randomUUID();
    jdbc.update("INSERT INTO platform_role (id, code, name) VALUES (?, ?, 'T')", role, "t-" + role);
    jdbc.update("INSERT INTO platform_role_permission (platform_role_id, permission) VALUES (?, 'platform.catalog.read')", role);
    jdbc.update("INSERT INTO platform_role_assignment (user_id, platform_role_id, created_by) VALUES (?, ?, 'test')",
        person.id(), role);
  }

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

  /** The browser after the federated sign-in, at the location the replayed authorization request answered with. */
  private record AfterSignIn(BrowserSession browser, String location) {}

  private AfterSignIn signInUpstream(String clientId, String subject) {
    UPSTREAM.nextSubject(subject);
    BrowserSession browser = new BrowserSession();
    browser.get(base() + "/oauth2/authorize?response_type=code&client_id=" + clientId + "&scope=openid&redirect_uri="
        + URLEncoder.encode(REDIRECT, StandardCharsets.UTF_8) + "&state=s1&code_challenge=" + CHALLENGE
        + "&code_challenge_method=S256");
    HttpResponse<String> start = browser.get(base() + "/oauth2/authorization/stub");
    HttpResponse<String> upstream = browser.get(BrowserSession.location(start));
    HttpResponse<String> callback = browser.get(BrowserSession.location(upstream));
    HttpResponse<String> resumed = browser.get(BrowserSession.location(callback));
    return new AfterSignIn(browser, BrowserSession.location(resumed));
  }

  private HttpResponse<String> submitStep(AfterSignIn step, String form) {
    HttpResponse<String> page = step.browser().get(step.location());
    assertThat(page.statusCode()).isEqualTo(200);
    return step.browser().submit(base() + "/login/mfa", form + "&_csrf=" + BrowserSession.csrfToken(page));
  }

  private String codeFromLocation(String redirect) {
    assertThat(redirect).startsWith(REDIRECT + "?code=");
    return Arrays.stream(URI.create(redirect).getRawQuery().split("&")).filter(p -> p.startsWith("code=")).findFirst()
        .orElseThrow().substring(5);
  }

  private Map<String, Object> exchange(String clientId, String code) {
    HttpResponse<String> response = BrowserSession.postForm(base() + "/oauth2/token", "grant_type=authorization_code"
        + "&client_id=" + clientId + "&code=" + code + "&redirect_uri=" + URLEncoder.encode(REDIRECT, StandardCharsets.UTF_8)
        + "&code_verifier=" + VERIFIER);
    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    return json.readValue(response.body(), new TypeReference<>() {});
  }

  /** Completes the MFA step with a form and returns the token response. */
  private Map<String, Object> throughTheStep(String clientId, Person person, String form) {
    AfterSignIn step = signInUpstream(clientId, person.subject());
    assertThat(URI.create(step.location()).getPath()).isEqualTo("/login/mfa");
    HttpResponse<String> done = submitStep(step, form);
    assertThat(done.statusCode()).isEqualTo(302);
    HttpResponse<String> resumed = step.browser().get(BrowserSession.location(done));
    return exchange(clientId, codeFromLocation(BrowserSession.location(resumed)));
  }

  private static JWTClaimsSet claims(String jwt) throws Exception {
    return SignedJWT.parse(jwt).getJWTClaimsSet();
  }

  @Test
  void aPersonWithAFactorGetsNoCodeBeforeTheStepAndTokensCarryAmrAndAcrAfterIt() throws Exception {
    Person person = person(true);
    platformRole(person);
    String clientId = registerClient();

    Map<String, Object> tokens = throughTheStep(clientId, person, "code=" + code(person.secret(), 1));

    JWTClaimsSet access = claims((String) tokens.get("access_token"));
    assertThat(access.getStringListClaim("amr")).containsExactly("fed", "otp");
    assertThat(access.getStringClaim("acr")).isEqualTo("urn:mnd:iam:acr:mfa");
    assertThat(access.getBooleanClaim("mfa_enabled")).isTrue();
    assertThat(access.getStringListClaim("platform_permissions")).containsExactly("platform.catalog.read");
    JWTClaimsSet id = claims((String) tokens.get("id_token"));
    assertThat(id.getStringListClaim("amr")).containsExactly("fed", "otp");
    assertThat(id.getStringClaim("acr")).isEqualTo("urn:mnd:iam:acr:mfa");

    // A refresh keeps the session's factor: still an MFA session, still platform codes.
    HttpResponse<String> refreshed = BrowserSession.postForm(base() + "/oauth2/token", "grant_type=refresh_token&client_id="
        + clientId + "&refresh_token=" + tokens.get("refresh_token"));
    assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
    Map<String, Object> second = json.readValue(refreshed.body(), new TypeReference<>() {});
    JWTClaimsSet again = claims((String) second.get("access_token"));
    assertThat(again.getStringListClaim("amr")).containsExactly("fed", "otp");
    assertThat(again.getStringListClaim("platform_permissions")).containsExactly("platform.catalog.read");
    logs.assertLogged(Severity.INFO, "com.mnd.iam.domain.authentication.config.MfaStepGateFilter", "auth.mfa.required");
    logs.assertNotContains(code(person.secret(), 1), person.secret());
  }

  @Test
  void aWrongCodeKeepsTheSessionAtTheStepAndIssuesNothing() {
    Person person = person(true);
    String clientId = registerClient();
    AfterSignIn step = signInUpstream(clientId, person.subject());

    HttpResponse<String> wrong = submitStep(step, "code=000000");

    assertThat(wrong.statusCode()).isEqualTo(200);
    assertThat(wrong.body()).contains("That code was not accepted");
    // The gate still stops the authorization request.
    HttpResponse<String> replay = step.browser().get(base() + "/oauth2/authorize?response_type=code&client_id=" + clientId
        + "&scope=openid&redirect_uri=" + URLEncoder.encode(REDIRECT, StandardCharsets.UTF_8) + "&state=s2&code_challenge="
        + CHALLENGE + "&code_challenge_method=S256");
    assertThat(URI.create(BrowserSession.location(replay)).getPath()).isEqualTo("/login/mfa");
  }

  @Test
  void aRecoveryCodeSatisfiesTheStepOnceAndIsConsumed() throws Exception {
    Person person = person(true);
    String clientId = registerClient();
    String recovery = person.recovery().codes().getFirst();

    Map<String, Object> tokens = throughTheStep(clientId, person, "recoveryCode=" + URLEncoder.encode(recovery, StandardCharsets.UTF_8));

    assertThat(claims((String) tokens.get("access_token")).getStringListClaim("amr")).containsExactly("fed", "otp");
    AfterSignIn again = signInUpstream(clientId, person.subject());
    HttpResponse<String> replayed = submitStep(again, "recoveryCode=" + URLEncoder.encode(recovery, StandardCharsets.UTF_8));
    assertThat(replayed.statusCode()).isEqualTo(200);
    assertThat(replayed.body()).contains("That code was not accepted");
    logs.assertNotContains(recovery);
  }

  @Test
  void fiveWrongCodesLockTheFactorEvenAgainstTheRightCode() {
    Person person = person(true);
    String clientId = registerClient();
    AfterSignIn step = signInUpstream(clientId, person.subject());
    for (int i = 0; i < 5; i++) {
      assertThat(submitStep(step, "code=00000" + i).statusCode()).isEqualTo(200);
    }

    HttpResponse<String> locked = submitStep(step, "code=" + code(person.secret(), 0));

    assertThat(locked.statusCode()).isEqualTo(200);
    assertThat(locked.body()).contains("That code was not accepted");
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.mfa.service.TotpService", "auth.mfa.locked");
  }

  @Test
  void aPersonWithoutAFactorIsNotAskedAndHasNoPlatformCodesEvenWithARole() throws Exception {
    Person person = person(false);
    platformRole(person);
    String clientId = registerClient();

    AfterSignIn done = signInUpstream(clientId, person.subject());

    Map<String, Object> tokens = exchange(clientId, codeFromLocation(done.location()));
    JWTClaimsSet access = claims((String) tokens.get("access_token"));
    assertThat(access.getStringListClaim("amr")).containsExactly("fed");
    assertThat(access.getStringClaim("acr")).isEqualTo("urn:mnd:iam:acr:fed");
    assertThat(access.getStringListClaim("platform_permissions")).isEmpty();
  }

  @Test
  void aLostDeviceIsResetByAPhoneCodeFromTheMfaPageAndEverySessionEnds() {
    Person person = person(true);
    String phone = "+849" + String.format("%08d", Math.abs(UUID.randomUUID().getMostSignificantBits()) % 100_000_000);
    jdbc.update("INSERT INTO auth_verification (id, auth_identity_id, entity_id, entity_type, code_provider, verified_at, requested_at) "
        + "VALUES (?, ?, ?, 'phone', 'zalo', now(), now())", "v-" + UUID.randomUUID(), person.id(), phone);
    AfterSignIn step = signInUpstream(registerClient(), person.subject());
    HttpResponse<String> mfaPage = step.browser().get(step.location());
    assertThat(mfaPage.body()).contains("/login/mfa/reset");

    // A page load sends nothing; the POST does.
    HttpResponse<String> resetPage = step.browser().get(base() + "/login/mfa/reset");
    assertThat(resetPage.statusCode()).isEqualTo(200);
    HttpResponse<String> sent = step.browser().submit(base() + "/login/mfa/reset/send",
        "_csrf=" + BrowserSession.csrfToken(resetPage));
    assertThat(sent.statusCode()).isEqualTo(302);
    HttpResponse<String> codePage = step.browser().get(base() + "/login/mfa/reset");
    assertThat(codePage.body()).contains("Enter the code sent to");
    HttpResponse<String> wrong = step.browser().submit(base() + "/login/mfa/reset",
        "code=000000&_csrf=" + BrowserSession.csrfToken(codePage));
    assertThat(wrong.statusCode()).isEqualTo(200);
    assertThat(wrong.body()).contains("That code was not accepted");
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_mfa_factor WHERE auth_identity_id = ? AND deleted_at IS NULL",
        Long.class, person.id())).isEqualTo(1);

    String code = sink.lastCode(phone);
    HttpResponse<String> done = step.browser().submit(base() + "/login/mfa/reset",
        "code=" + code + "&_csrf=" + BrowserSession.csrfToken(wrong));
    assertThat(done.statusCode()).isEqualTo(302);
    assertThat(BrowserSession.location(done)).endsWith("/login?mfaReset");
    assertThat(jdbc.queryForObject("SELECT count(*) FROM auth_mfa_factor WHERE auth_identity_id = ? AND deleted_at IS NULL",
        Long.class, person.id())).isZero();
    // Every session of the identity is gone: the old cookie no longer leads anywhere signed in.
    HttpResponse<String> after = step.browser().get(base() + "/login/mfa/reset");
    assertThat(after.statusCode()).isIn(302, 401);
    logs.assertNotContains(code, person.secret());
  }

  @Test
  void theMfaPageNeedsASignedInSessionAndAPostNeedsTheCsrfToken() {
    HttpResponse<String> anonymous = new BrowserSession().get(base() + "/login/mfa");
    assertThat(anonymous.statusCode()).isIn(302, 401);

    Person person = person(true);
    AfterSignIn step = signInUpstream(registerClient(), person.subject());
    HttpResponse<String> noToken = step.browser().submit(base() + "/login/mfa", "code=" + code(person.secret(), 0));
    assertThat(noToken.statusCode()).isEqualTo(403);
  }
}
