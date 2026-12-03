package com.mnd.iam.domain.apikey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.exception.ResourceNotFoundException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.apikey.dto.ApiKeyPrincipal;
import com.mnd.iam.domain.apikey.dto.ApiKeyType;
import com.mnd.iam.domain.apikey.dto.ApiKeyView;
import com.mnd.iam.domain.apikey.dto.CreatedApiKey;
import com.mnd.iam.domain.apikey.service.ApiKeyContract;
import com.mnd.iam.testsupport.BrowserSession;
import com.mnd.iam.testsupport.LogCapture;
import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;

/** E05-T01: API keys on PostgreSQL: issuance and storage, authentication, ownership, revocation, and the HTTP routes. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = "spring.datasource.hikari.maximum-pool-size=6")
@Import(PostgresTestConfiguration.class)
class ApiKeyPostgresTest {

  private static final String AUDIT = "audit.apikey.key";

  @RegisterExtension final LogCapture logs = new LogCapture();

  @LocalServerPort int port;
  @Autowired ApiKeyContract keys;
  @Autowired JdbcTemplate jdbc;

  private String creator() {
    String id = "ident_" + UUID.randomUUID();
    jdbc.update("INSERT INTO auth_identity (id) VALUES (?)", id);
    return id;
  }

  private HttpResponse<String> call(String method, String path, String credential, String body) throws Exception {
    HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
        .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body))
        .header("Content-Type", "application/json");
    if (credential != null) {
      request.header("Authorization", "Bearer " + credential);
    }
    return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
  }

  @Test
  void aCredentialHasTheDocumentedShapeAndOnlyASaltedDigestIsStored() {
    String owner = creator();

    CreatedApiKey created = keys.create(owner, "  Storefront  ", ApiKeyType.PUBLISHABLE);

    assertThat(created.credential()).startsWith("pk_" + created.id() + "_");
    assertThat(created.title()).isEqualTo("Storefront");
    assertThat(created.toString()).doesNotContain(created.credential());
    assertThat(created.redacted()).doesNotContain(created.credential().substring(created.credential().length() - 43));
    String secret = created.credential().substring(created.credential().length() - 43);
    var row = jdbc.queryForMap("SELECT token, salt, redacted, type, created_by FROM api_key WHERE id = ?", created.id());
    assertThat(row.get("type")).isEqualTo("publishable");
    assertThat(row.get("created_by")).isEqualTo(owner);
    assertThat(row.values().stream().map(String::valueOf)).noneMatch(value -> value.contains(secret));
    assertThat(java.util.Base64.getUrlDecoder().decode((String) row.get("salt"))).hasSize(16);
    assertThat(keys.create(owner, "Another", ApiKeyType.PUBLISHABLE).credential()).isNotEqualTo(created.credential());
    logs.assertLogged(Severity.NOTICE, AUDIT, "key.created key=" + created.id() + " type=PUBLISHABLE");
    logs.assertNotContains(secret, created.credential());
  }

  @Test
  void validCredentialsAuthenticateWithTheirTypeAndCreatorOnly() {
    String owner = creator();
    CreatedApiKey secret = keys.create(owner, "Server", ApiKeyType.SECRET);
    CreatedApiKey publishable = keys.create(owner, "Browser", ApiKeyType.PUBLISHABLE);

    assertThat(keys.authenticate(secret.credential())).contains(new ApiKeyPrincipal(secret.id(), ApiKeyType.SECRET, owner));
    assertThat(keys.authenticate(publishable.credential()))
        .contains(new ApiKeyPrincipal(publishable.id(), ApiKeyType.PUBLISHABLE, owner));
    assertThat(keys.isActivePublishableKey(publishable.id())).isTrue();
    assertThat(keys.isActivePublishableKey(secret.id())).isFalse();
    assertThat(keys.isActivePublishableKey(" ")).isFalse();
    assertThat(keys.isActivePublishableKey("unknown")).isFalse();
  }

  @Test
  void aWrongSecretAWrongPrefixAndMalformedCredentialsAreRejectedAndLogged() {
    String owner = creator();
    CreatedApiKey created = keys.create(owner, "Server", ApiKeyType.SECRET);
    String credential = created.credential();
    String wrongSecret = credential.substring(0, credential.length() - 1) + (credential.endsWith("A") ? "B" : "A");
    String wrongPrefix = "pk_" + credential.substring(3);

    for (String bad : new String[] {wrongSecret, wrongPrefix, "sk_" + created.id(), "sk_", "pk_x_y", "sk_unknown_" + "a".repeat(43), "", null}) {
      assertThat(keys.authenticate(bad)).as(String.valueOf(bad)).isEmpty();
    }
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.apikey.service.ApiKeyService", "apikey.auth.rejected reason=mismatch");
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.apikey.service.ApiKeyService", "apikey.auth.rejected reason=malformed");
    logs.assertNotContains(credential, wrongSecret);
  }

  @Test
  void aRevokedDeletedOrOrphanedKeyIsRejected() {
    String owner = creator();
    CreatedApiKey revoked = keys.create(owner, "R", ApiKeyType.PUBLISHABLE);
    CreatedApiKey deleted = keys.create(owner, "D", ApiKeyType.PUBLISHABLE);
    String orphanOwner = creator();
    CreatedApiKey orphan = keys.create(orphanOwner, "O", ApiKeyType.PUBLISHABLE);

    keys.revoke(owner, revoked.id());
    jdbc.update("UPDATE api_key SET deleted_at = now() WHERE id = ?", deleted.id());
    jdbc.update("UPDATE auth_identity SET deleted_at = now() WHERE id = ?", orphanOwner);

    for (CreatedApiKey key : List.of(revoked, deleted, orphan)) {
      assertThat(keys.authenticate(key.credential())).as(key.title()).isEmpty();
      assertThat(keys.isActivePublishableKey(key.id())).as(key.title()).isFalse();
    }
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.apikey.service.ApiKeyService", "apikey.auth.rejected reason=revoked");
    logs.assertLogged(Severity.WARNING, "com.mnd.iam.domain.apikey.service.ApiKeyService", "apikey.auth.rejected reason=creatorInactive");
    assertThatThrownBy(() -> keys.create(orphanOwner, "x", ApiKeyType.SECRET)).isInstanceOf(ForbiddenException.class);
  }

  @Test
  void lastUsedIsWrittenAtMostOncePerMinute() {
    String owner = creator();
    CreatedApiKey key = keys.create(owner, "K", ApiKeyType.SECRET);
    assertThat(jdbc.queryForObject("SELECT last_used_at FROM api_key WHERE id = ?", Object.class, key.id())).isNull();

    keys.authenticate(key.credential());
    var first = jdbc.queryForObject("SELECT last_used_at FROM api_key WHERE id = ?", java.time.OffsetDateTime.class, key.id());
    keys.authenticate(key.credential());
    assertThat(jdbc.queryForObject("SELECT last_used_at FROM api_key WHERE id = ?", java.time.OffsetDateTime.class, key.id()))
        .isEqualTo(first);

    jdbc.update("UPDATE api_key SET last_used_at = now() - interval '2 minutes' WHERE id = ?", key.id());
    keys.authenticate(key.credential());
    assertThat(jdbc.queryForObject("SELECT last_used_at > now() - interval '1 minute' FROM api_key WHERE id = ?", Boolean.class,
        key.id())).isTrue();
    // A rejected credential never writes it.
    CreatedApiKey other = keys.create(owner, "K2", ApiKeyType.SECRET);
    keys.authenticate(other.credential().substring(0, other.credential().length() - 1) + "~");
    assertThat(jdbc.queryForObject("SELECT last_used_at FROM api_key WHERE id = ?", Object.class, other.id())).isNull();
  }

  @Test
  void ownersListAndRevokeTheirOwnKeysOnly() {
    String owner = creator();
    String stranger = creator();
    CreatedApiKey mine = keys.create(owner, "Mine", ApiKeyType.PUBLISHABLE);
    CreatedApiKey theirs = keys.create(stranger, "Theirs", ApiKeyType.PUBLISHABLE);

    assertThat(keys.list(owner)).extracting(ApiKeyView::id).containsExactly(mine.id());
    assertThatThrownBy(() -> keys.revoke(owner, theirs.id())).isInstanceOf(ResourceNotFoundException.class);
    assertThatThrownBy(() -> keys.revoke(owner, "unknown")).isInstanceOf(ResourceNotFoundException.class);

    ApiKeyView first = keys.revoke(owner, mine.id());
    String revokedBy = jdbc.queryForObject("SELECT revoked_by FROM api_key WHERE id = ?", String.class, mine.id());
    jdbc.update("UPDATE api_key SET revoked_at = revoked_at - interval '1 hour' WHERE id = ?", mine.id());
    ApiKeyView again = keys.revoke(owner, mine.id());

    assertThat(first.revokedAt()).isNotNull();
    assertThat(again.revokedAt()).isBefore(first.revokedAt());
    assertThat(revokedBy).isEqualTo(owner);
    assertThat(keys.list(owner)).hasSize(1).first().satisfies(view -> assertThat(view.revokedAt()).isNotNull());
    assertThat(keys.list(owner).toString()).doesNotContain(mine.credential());
    logs.assertLogged(Severity.NOTICE, AUDIT, "key.revoked key=" + mine.id());
  }

  @Test
  void titleAndTypeAreValidated() {
    String owner = creator();
    assertThatThrownBy(() -> keys.create(owner, " ", ApiKeyType.SECRET)).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> keys.create(owner, "x".repeat(256), ApiKeyType.SECRET)).isInstanceOf(BadRequestException.class);
    assertThatThrownBy(() -> keys.create(owner, "ok", null)).isInstanceOf(BadRequestException.class);
  }

  @Test
  void aSecretKeyManagesItsCreatorsKeysOverHttpAndNothingElseDoes() throws Exception {
    String owner = creator();
    CreatedApiKey management = keys.create(owner, "Management", ApiKeyType.SECRET);
    CreatedApiKey publishable = keys.create(owner, "Browser", ApiKeyType.PUBLISHABLE);

    HttpResponse<String> created = call("POST", "/keys", management.credential(), "{\"title\":\"CI\",\"type\":\"publishable\"}");
    assertThat(created.statusCode()).as(created.body()).isEqualTo(200);
    assertThat(created.body()).contains("\"credential\":\"pk_");
    String newId = created.body().replaceAll("(?s).*\"id\":\"([^\"]+)\".*", "$1");

    HttpResponse<String> listed = call("GET", "/keys", management.credential(), null);
    assertThat(listed.statusCode()).isEqualTo(200);
    assertThat(listed.body()).contains(newId, management.id()).doesNotContain("\"credential\"").doesNotContain(management.credential());
    assertThat(call("DELETE", "/keys/" + newId, management.credential(), null).statusCode()).isEqualTo(200);
    assertThat(call("DELETE", "/keys/" + newId, management.credential(), null).statusCode()).isEqualTo(200);
    assertThat(call("DELETE", "/keys/unknown", management.credential(), null).statusCode()).isEqualTo(404);
    assertThat(call("POST", "/keys", management.credential(), "{\"title\":\"\",\"type\":\"secret\"}").statusCode()).isEqualTo(400);

    // A publishable key is authenticated but may not manage keys; a bad key and no key are 401.
    assertThat(call("GET", "/keys", publishable.credential(), null).statusCode()).isEqualTo(403);
    assertThat(call("GET", "/keys", management.credential() + "x", null).statusCode()).isEqualTo(401);
    assertThat(call("GET", "/keys", null, null).statusCode()).isEqualTo(401);
    // A key is never a person: it is refused on a person route.
    assertThat(call("GET", "/iam/me", management.credential(), null).statusCode()).isEqualTo(403);
    // Once revoked, the management key itself stops working.
    keys.revoke(owner, management.id());
    assertThat(call("GET", "/keys", management.credential(), null).statusCode()).isEqualTo(401);
    logs.assertNotContains(management.credential(), publishable.credential());
  }
}
