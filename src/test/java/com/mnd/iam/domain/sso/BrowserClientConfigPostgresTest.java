package com.mnd.iam.domain.sso;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/** E07-T04: a client named in {@code iam.clients.browser[n]} exists after the real application started (idempotent across contexts). */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(properties = {"spring.datasource.hikari.maximum-pool-size=4",
    "iam.clients.browser[0].client-id=cfg-admin-app", "iam.clients.browser[0].name=Admin app",
    "iam.clients.browser[0].redirect-uris=https://admin.example.com/auth/callback",
    "iam.clients.browser[0].post-logout-redirect-uris=https://admin.example.com/",
    "iam.clients.browser[0].scopes=profile,email"})
@Import(PostgresTestConfiguration.class)
class BrowserClientConfigPostgresTest {

  @Autowired RegisteredClientRepository clients;

  @Test
  void theConfiguredClientIsRegisteredAtStartup() {
    RegisteredClient client = clients.findByClientId("cfg-admin-app");
    assertThat(client).isNotNull();
    assertThat(client.getScopes()).containsExactlyInAnyOrder("openid", "profile", "email");
    assertThat(client.getRedirectUris()).containsExactly("https://admin.example.com/auth/callback");
  }
}
