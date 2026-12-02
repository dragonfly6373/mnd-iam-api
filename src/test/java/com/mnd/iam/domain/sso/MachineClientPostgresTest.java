package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.rbac.dto.StoreStatus;
import com.mnd.iam.domain.rbac.service.StoreDirectoryContract;
import com.mnd.iam.domain.sso.dto.MachineClientCredentials;
import com.mnd.iam.domain.sso.service.MachineClientContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/** E03-T06: machine clients (client credentials) for services and store-bound POS terminals, through real HTTP. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "spring.datasource.hikari.maximum-pool-size=4")
@Import(PostgresTestConfiguration.class)
class MachineClientPostgresTest {

  private static final String AUDIT = "audit.sso.machine_client";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @LocalServerPort int port;
  @Autowired MachineClientContract machines;
  @Autowired StoreDirectoryContract directory;
  @Autowired JsonMapper json;

  private String activeStore() {
    String store = "store_" + UUID.randomUUID();
    directory.applyChange(store, StoreStatus.ACTIVE, OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1));
    return store;
  }

  private static String clientId() {
    return "pos-" + UUID.randomUUID().toString().substring(0, 12);
  }

  private HttpResponse<String> token(MachineClientCredentials credentials, String body) {
    String basic = Base64.getEncoder().encodeToString(
        (credentials.clientId() + ":" + credentials.clientSecret()).getBytes(StandardCharsets.UTF_8));
    return BrowserSession.postForm("http://localhost:" + port + "/oauth2/token", body, "Authorization", "Basic " + basic);
  }

  private Map<String, Object> body(HttpResponse<String> response) {
    return json.readValue(response.body(), new TypeReference<>() {});
  }

  private static JWTClaimsSet claims(HttpResponse<String> response, JsonMapper json) throws Exception {
    Map<String, Object> tokens = json.readValue(response.body(), new TypeReference<>() {});
    return SignedJWT.parse((String) tokens.get("access_token")).getJWTClaimsSet();
  }

  @Test
  void aPosTokenCarriesItsOwnStoreWhateverTheRequestSays() throws Exception {
    String store = activeStore();
    MachineClientCredentials pos = machines.registerPosClient("runbook", clientId(), store);

    HttpResponse<String> response = token(pos, "grant_type=client_credentials&scope=pos&store_id=store_of_someone_else");

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    JWTClaimsSet claims = claims(response, json);
    assertThat(claims.getSubject()).isEqualTo(pos.clientId());
    assertThat(claims.getStringClaim("store_id")).isEqualTo(store);
    assertThat(claims.getStringClaim("client_kind")).isEqualTo("pos");
    assertThat(claims.getClaim("claims_version")).isEqualTo(1L);
    assertThat(claims.getClaims()).doesNotContainKeys("store_permissions", "platform_permissions", "mfa_enabled");
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.machineClient.registered kind=pos clientId=");
    logs.assertNotContains(pos.clientSecret());
  }

  @Test
  void aPosClientCannotBeBoundToAnInactiveOrUnknownStore() {
    String store = "store_" + UUID.randomUUID();
    directory.applyChange(store, StoreStatus.DEACTIVATED, OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1));
    assertThatThrownBy(() -> machines.registerPosClient("runbook", clientId(), store))
        .isInstanceOf(ResourceNotFoundException.class);
    assertThatThrownBy(() -> machines.registerPosClient("runbook", clientId(), "store_unknown_" + UUID.randomUUID()))
        .isInstanceOf(ResourceNotFoundException.class);
    assertThatThrownBy(() -> machines.registerPosClient("runbook", clientId(), null))
        .isInstanceOf(ResourceNotFoundException.class);
  }

  @Test
  void aServiceClientGetsItsScopesAndNoStore() throws Exception {
    MachineClientCredentials service = machines.registerServiceClient("runbook", "store-api-" + UUID.randomUUID(),
        Set.of(MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE));

    HttpResponse<String> response = token(service, "grant_type=client_credentials&scope="
        + MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE);

    assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
    JWTClaimsSet claims = claims(response, json);
    assertThat(claims.getStringClaim("client_kind")).isEqualTo("service");
    assertThat(claims.getClaims()).doesNotContainKey("store_id");
    assertThat(claims.getStringListClaim("scope")).containsExactly(MachineClientContract.SCOPE_STORE_DIRECTORY_WRITE);
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.machineClient.registered kind=service clientId=");
  }

  @Test
  void aScopeTheClientWasNotRegisteredForIsRefused() {
    MachineClientCredentials service = machines.registerServiceClient("runbook", "svc-" + UUID.randomUUID(), Set.of("a.read"));

    HttpResponse<String> response = token(service, "grant_type=client_credentials&scope=iam.store_directory.write");

    assertThat(response.statusCode()).isEqualTo(400);
    assertThat(body(response)).containsEntry("error", "invalid_scope");
  }

  @Test
  void rotatingTheSecretStopsTheOldOneAtOnce() {
    MachineClientCredentials before = machines.registerServiceClient("runbook", "svc-" + UUID.randomUUID(), Set.of("a.read"));
    assertThat(token(before, "grant_type=client_credentials&scope=a.read").statusCode()).isEqualTo(200);

    MachineClientCredentials after = machines.rotateSecret("runbook", before.clientId());

    assertThat(after.clientId()).isEqualTo(before.clientId());
    assertThat(after.clientSecret()).isNotEqualTo(before.clientSecret());
    HttpResponse<String> old = token(before, "grant_type=client_credentials&scope=a.read");
    assertThat(old.statusCode()).isEqualTo(401);
    assertThat(body(old)).containsEntry("error", "invalid_client");
    assertThat(token(after, "grant_type=client_credentials&scope=a.read").statusCode()).isEqualTo(200);
    logs.assertLogged(Severity.NOTICE, AUDIT, "sso.machineClient.secretRotated kind=service clientId=");
    logs.assertNotContains(before.clientSecret(), after.clientSecret());
  }

  @Test
  void onlyMachineClientsCanBeRotatedAndDuplicatesAndBadInputAreRefused() {
    assertThatThrownBy(() -> machines.rotateSecret("runbook", "no-such-client")).isInstanceOf(ResourceNotFoundException.class);
    assertThatThrownBy(() -> machines.rotateSecret("runbook", null)).isInstanceOf(ResourceNotFoundException.class);

    String id = "svc-" + UUID.randomUUID();
    machines.registerServiceClient("runbook", id, Set.of("a.read"));
    assertThatThrownBy(() -> machines.registerServiceClient("runbook", id, Set.of("a.read"))).isInstanceOf(ConflictException.class);
    assertThatThrownBy(() -> machines.registerServiceClient("runbook", "Bad Id", Set.of("a.read"))).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> machines.registerServiceClient("runbook", "svc-" + UUID.randomUUID(), Set.of()))
        .isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> machines.registerServiceClient("runbook", "svc-" + UUID.randomUUID(), Set.of("a b")))
        .isInstanceOf(BadRequestException.class);
  }

  @Test
  void theCredentialsRecordNeverPrintsItsSecret() {
    MachineClientCredentials credentials = machines.registerServiceClient("runbook", "svc-" + UUID.randomUUID(), Set.of("a.read"));
    assertThat(credentials.toString()).doesNotContain(credentials.clientSecret()).contains("[redacted]");
    assertThat(credentials.clientSecret()).hasSizeGreaterThanOrEqualTo(43);
  }
}
