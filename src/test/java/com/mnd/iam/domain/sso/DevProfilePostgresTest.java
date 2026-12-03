package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/** E03-T09: with the {@code dev} profile the login-test client and the {@code mock} upstream exist and work together. */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {"spring.profiles.active=dev", "spring.datasource.hikari.maximum-pool-size=6"})
@Import(PostgresTestConfiguration.class)
class DevProfilePostgresTest {

  @LocalServerPort int port;
  @Autowired RegisteredClientRepository clients;
  @Autowired ClientRegistrationRepository upstreams;

  @Test
  void theLoginTestClientAndTheMockUpstreamAreRegistered() throws Exception {
    RegisteredClient client = clients.findByClientId("login-test");
    assertThat(client).isNotNull();
    assertThat(client.getClientSecret()).isNull();
    assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
    assertThat(upstreams.findByRegistrationId("mock")).isNotNull();

    // The sign-in start redirects to the mock provider (its container is not needed for the redirect).
    HttpResponse<String> start = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build().send(
        HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/authorization/mock")).build(),
        HttpResponse.BodyHandlers.ofString());
    assertThat(start.statusCode()).isEqualTo(302);
    assertThat(start.headers().firstValue("Location").orElse("")).startsWith("http://localhost:8090/default/authorize");
  }

  @Test
  void aPreflightFromThePageOriginIsAnsweredForUserInfo() throws Exception {
    HttpResponse<String> preflight = HttpClient.newHttpClient().send(
        HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/userinfo"))
            .method("OPTIONS", HttpRequest.BodyPublishers.noBody())
            .header("Origin", "http://localhost:5173").header("Access-Control-Request-Method", "GET").header("Access-Control-Request-Headers", "authorization").build(),
        HttpResponse.BodyHandlers.ofString());
    assertThat(preflight.statusCode()).as(preflight.headers().toString()).isEqualTo(200);
    assertThat(preflight.headers().firstValue("Access-Control-Allow-Origin")).contains("http://localhost:5173");
  }
}
