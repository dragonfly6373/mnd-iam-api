package com.mnd.iam.domain.sso.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.domain.sso.service.TokenClaimsContract;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;

/** ADR-008: extra audiences on person access tokens only; empty setting = unchanged. */
class TokenClaimsCustomizerTest {

  private static final String CLIENT = "admin-app";

  private final TokenClaimsContract contract = new TokenClaimsContract() {
    @Override
    public Map<String, Object> accessTokenClaims(String authIdentityId, String requestedStoreId, boolean mfaSession) {
      return Map.of("claims_version", 1);
    }
  };

  @Test
  void emptySettingLeavesTheAudienceAsTheClientId() {
    assertThat(audience("", AuthorizationGrantType.AUTHORIZATION_CODE, OAuth2TokenType.ACCESS_TOKEN))
        .containsExactly(CLIENT);
  }

  @Test
  void configuredAudienceFollowsTheClientIdOnPersonTokens() {
    for (AuthorizationGrantType grant : List.of(AuthorizationGrantType.AUTHORIZATION_CODE,
        AuthorizationGrantType.REFRESH_TOKEN, AuthorizationGrantType.TOKEN_EXCHANGE)) {
      assertThat(audience("store-api", grant, OAuth2TokenType.ACCESS_TOKEN)).containsExactly(CLIENT, "store-api");
    }
  }

  @Test
  void theNotificationApiAudienceFollowsStoreApiInTheConfiguredListOrder() {
    assertThat(audience("store-api,notification-api", AuthorizationGrantType.AUTHORIZATION_CODE, OAuth2TokenType.ACCESS_TOKEN))
        .containsExactly(CLIENT, "store-api", "notification-api");
    assertThat(audience("store-api,notification-api", AuthorizationGrantType.CLIENT_CREDENTIALS, OAuth2TokenType.ACCESS_TOKEN))
        .containsExactly(CLIENT);
  }

  @Test
  void duplicatesCollapseAndOrderIsKept() {
    assertThat(audience(" store-api , other,store-api,admin-app", AuthorizationGrantType.AUTHORIZATION_CODE,
        OAuth2TokenType.ACCESS_TOKEN)).containsExactly(CLIENT, "store-api", "other");
  }

  @Test
  void machineAndIdTokensAreUnchanged() {
    assertThat(audience("store-api", AuthorizationGrantType.CLIENT_CREDENTIALS, OAuth2TokenType.ACCESS_TOKEN))
        .containsExactly(CLIENT);
    assertThat(audience("store-api", AuthorizationGrantType.AUTHORIZATION_CODE, new OAuth2TokenType("id_token")))
        .containsExactly(CLIENT);
  }

  @Test
  void blankEntryStopsStartup() {
    for (String bad : List.of(" ", "store-api,", ",store-api", "a,,b")) {
      assertThatThrownBy(() -> new TokenClaimsCustomizer(contract, bad)).isInstanceOf(IllegalStateException.class)
          .hasMessageContaining("IAM_ACCESS_TOKEN_EXTRA_AUDIENCES");
    }
  }

  @SuppressWarnings("unchecked")
  private List<String> audience(String setting, AuthorizationGrantType grant, OAuth2TokenType type) {
    RegisteredClient client = RegisteredClient.withId("1").clientId(CLIENT)
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).authorizationGrantType(grant)
        .redirectUri("https://app.example/cb").build();
    JwtClaimsSet.Builder claims = JwtClaimsSet.builder().issuer("https://iam.example").subject("ident_1")
        .audience(new ArrayList<>(List.of(CLIENT))).issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60));
    JwtEncodingContext context = JwtEncodingContext.with(JwsHeader.with(org.springframework.security.oauth2.jose.jws.SignatureAlgorithm.RS256), claims)
        .registeredClient(client).principal(new TestingAuthenticationToken("ident_1", "n"))
        .authorizationGrantType(grant).tokenType(type).build();
    new TokenClaimsCustomizer(contract, setting).customize(context);
    return (List<String>) context.getClaims().build().getClaims().get("aud");
  }
}
