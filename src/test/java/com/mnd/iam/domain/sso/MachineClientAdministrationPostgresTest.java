package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.api.ApiErrorCode;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.dto.StepUpProof;
import com.mnd.iam.domain.mfa.dto.TotpEnrollment;
import com.mnd.iam.domain.mfa.service.StepUpContract;
import com.mnd.iam.domain.mfa.service.TotpContract;
import com.mnd.iam.domain.mfa.service.TotpTestCodes;
import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.sso.dto.MachineClientCredentials;
import com.mnd.iam.domain.sso.service.MachineClientAdministrationContract;
import com.mnd.iam.domain.sso.service.MachineClientContract;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/** E03-T06 operator route (user decision 2026-12-03, Q20): permission, step-up proof, once-only secret, rollback. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest
@Import(PostgresTestConfiguration.class)
class MachineClientAdministrationPostgresTest {

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Autowired MachineClientAdministrationContract admin;
  @Autowired StepUpContract stepUp;
  @Autowired TotpContract totp;
  @Autowired IdentityResolutionContract identities;
  @Autowired RegisteredClientRepository clients;
  @Autowired JdbcTemplate jdbc;

  private record Operator(String id, String secret, int[] counter) {}

  private Operator operator(PlatformPermission permission) {
    String id = identities.provisionFederatedIdentity("stub", "s-" + UUID.randomUUID(), IdentityProvenance.signIn("x"))
        .authIdentityId();
    TotpEnrollment enrollment = totp.enroll(id);
    totp.confirmEnrollment(id, enrollment.factorId(), TotpTestCodes.code(enrollment.secret(), 0));
    jdbc.update("INSERT INTO \"user\" (id, email) VALUES (?, ?)", id, id + "@example.test");
    String role = "prole_" + UUID.randomUUID();
    jdbc.update("INSERT INTO platform_role (id, code, name) VALUES (?, ?, 'Test')", role, "test-" + role);
    jdbc.update("INSERT INTO platform_role_permission (platform_role_id, permission) VALUES (?, ?)", role, permission.code());
    jdbc.update("INSERT INTO platform_role_assignment (user_id, platform_role_id, created_by) VALUES (?, ?, 'test')", id, role);
    return new Operator(id, enrollment.secret(), new int[] {1});
  }

  /**
   * A fresh proof for the client. The first one per operator comes from the real TOTP step-up; later ones are rows written as
   * the step-up service writes them (the TOTP replay guard allows one code per 30-second step).
   */
  private String proof(Operator operator, String clientId) {
    String target = MachineClientAdministrationContract.stepUpTarget(clientId);
    if (operator.counter()[0] == 1) {
      operator.counter()[0]++;
      StepUpProof proof = stepUp.completeTotp(operator.id(), StepUpAction.PLATFORM_ROLE_CHANGE, target,
          TotpTestCodes.code(operator.secret(), 1));
      return proof.stepUpToken();
    }
    String token = Base64.getUrlEncoder().withoutPadding().encodeToString(UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8));
    jdbc.update("INSERT INTO auth_step_up_proof (id, auth_identity_id, action, target_ref, proof_hash, method, expires_at) "
        + "VALUES (?, ?, ?, ?, ?, ?, now() + interval '5 minutes')", "p-" + UUID.randomUUID(), operator.id(),
        StepUpAction.PLATFORM_ROLE_CHANGE.name(), target, sha256(token), "TOTP");
    return token;
  }

  private static String sha256(String token) {
    try {
      return Base64.getUrlEncoder().withoutPadding()
          .encodeToString(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static String clientId() {
    return "svc-" + UUID.randomUUID().toString().substring(0, 12);
  }

  @Test
  void anOperatorWithThePermissionAndAProofRegistersAServiceClientAndSeesTheSecretOnce() {
    Operator operator = operator(PlatformPermission.PLATFORM_IAM_CLIENTS_MANAGE);
    String clientId = clientId();

    MachineClientCredentials credentials = admin.registerServiceClient(operator.id(), clientId,
        Set.of(MachineClientContract.SCOPE_STEP_UP_CONSUME), proof(operator, clientId));

    assertThat(credentials.clientSecret()).isNotBlank();
    assertThat(clients.findByClientId(clientId).getClientSecret()).startsWith("{bcrypt}").doesNotContain(credentials.clientSecret());
    logs.assertLogged(Severity.NOTICE, "audit.sso.machine_client", "sso.machineClient.registered kind=service");
    logs.assertNotContains(credentials.clientSecret());

    MachineClientCredentials rotated = admin.rotateSecret(operator.id(), clientId, proof(operator, clientId));
    assertThat(rotated.clientSecret()).isNotEqualTo(credentials.clientSecret());
    logs.assertNotContains(rotated.clientSecret());
  }

  @Test
  void withoutThePermissionOrTheProofNothingIsRegistered() {
    Operator wrongPermission = operator(PlatformPermission.PLATFORM_ROLES_GRANT);
    Operator allowed = operator(PlatformPermission.PLATFORM_IAM_CLIENTS_MANAGE);
    String clientId = clientId();
    String proof = proof(allowed, clientId);

    assertThatThrownBy(() -> admin.registerServiceClient(wrongPermission.id(), clientId,
        Set.of(MachineClientContract.SCOPE_STEP_UP_CONSUME), proof)).isInstanceOf(ForbiddenException.class);
    assertThatThrownBy(() -> admin.registerServiceClient(allowed.id(), clientId,
        Set.of(MachineClientContract.SCOPE_STEP_UP_CONSUME), null))
        .isInstanceOfSatisfying(ForbiddenException.class, e -> assertThat(e.getCode()).isEqualTo(ApiErrorCode.STEP_UP_REQUIRED));
    assertThat(clients.findByClientId(clientId)).isNull();
    // A proof bound to another client does not open this one, and the refusals did not consume it.
    assertThatThrownBy(() -> admin.registerServiceClient(allowed.id(), clientId() , Set.of(MachineClientContract.SCOPE_STEP_UP_CONSUME), proof))
        .isInstanceOf(ForbiddenException.class);
    assertThat(admin.registerServiceClient(allowed.id(), clientId, Set.of(MachineClientContract.SCOPE_STEP_UP_CONSUME), proof)
        .clientId()).isEqualTo(clientId);
    logs.assertLogged(Severity.WARNING, "audit.sso.machine_client",
        "sso.machineClient.admin.rejected actor=" + wrongPermission.id() + " reason=missingPermission");
  }

  @Test
  void aTakenIdAnUnknownStoreOrAScopeOutsideTheCatalogKeepsTheProofUsable() {
    Operator operator = operator(PlatformPermission.PLATFORM_IAM_CLIENTS_MANAGE);
    String taken = clientId();
    admin.registerServiceClient(operator.id(), taken, Set.of(MachineClientContract.SCOPE_PHONE_VERIFICATION_READ),
        proof(operator, taken));

    String again = proof(operator, taken);
    assertThatThrownBy(() -> admin.registerServiceClient(operator.id(), taken,
        Set.of(MachineClientContract.SCOPE_PHONE_VERIFICATION_READ), again)).isInstanceOf(ConflictException.class);
    assertThatThrownBy(() -> admin.registerServiceClient(operator.id(), clientId(), Set.of("admin.everything"), again))
        .isInstanceOf(BadRequestException.class);
    String posId = clientId();
    String posProof = proof(operator, posId);
    assertThatThrownBy(() -> admin.registerPosClient(operator.id(), posId, "store_missing_" + UUID.randomUUID(), posProof))
        .isInstanceOf(ResourceNotFoundException.class);
    // The proofs of the failed calls are still unused: the conflict's proof opens the same id's secret rotation.
    assertThat(admin.rotateSecret(operator.id(), taken, again).clientId()).isEqualTo(taken);
  }

  @Test
  void aMiniAppClientHasNoSecret() {
    Operator operator = operator(PlatformPermission.PLATFORM_IAM_CLIENTS_MANAGE);
    String clientId = clientId();
    admin.registerMiniAppClient(operator.id(), clientId, proof(operator, clientId));
    assertThat(clients.findByClientId(clientId).getClientSecret()).isNull();
  }
}
