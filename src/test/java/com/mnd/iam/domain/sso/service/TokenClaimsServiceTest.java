package com.mnd.iam.domain.sso.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.dto.ResolvedPermissions;
import com.mnd.iam.domain.rbac.dto.StorePermission;
import com.mnd.iam.testsupport.LogCapture;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

/** E03-T05: the claims contract, version 1 (see .rules/docs/02-2_SAD_Token_Claims.md). */
class TokenClaimsServiceTest {

  /** Byte budget of an encoded access token (contract §5). */
  static final int BUDGET_BYTES = 4096;

  @RegisterExtension final LogCapture logs = new LogCapture();

  private ResolvedPermissions resolved = new ResolvedPermissions("ident_1", Map.of(), List.of());
  private boolean mfa;

  private List<String> holders = List.of();

  private final TokenClaimsService service =
      new TokenClaimsService(identity -> resolved, identity -> mfa, identity -> holders);

  @Test
  void theAccountHolderClaimCarriesOnlyOpaqueIdsAndIsEmptyWithoutAHolder() {
    claimsFor(List.of("holder_a", "holder_b"));
    holders = List.of();
    assertThat(service.accessTokenClaims("ident_1", null)).containsEntry("account_holder", List.of());
  }

  private void claimsFor(List<String> ids) {
    holders = ids;
    Map<String, Object> claims = service.accessTokenClaims("ident_1", null);
    assertThat(claims).containsEntry("account_holder", ids);
    assertThat(claims.get("account_holder")).isInstanceOf(java.util.ArrayList.class);
  }

  @Test
  void aPersonWithOneStoreGetsThatStoreActive() {
    resolved = new ResolvedPermissions("ident_1", Map.of("store_a", List.of("order.read", "payment.read")),
        List.of("platform.catalog.read"));
    mfa = true;

    Map<String, Object> claims = service.accessTokenClaims("ident_1", null, true);

    assertThat(claims).containsEntry("claims_version", 1).containsEntry("mfa_enabled", true)
        .containsEntry("amr", List.of("fed", "otp")).containsEntry("acr", TokenClaimsContract.ACR_MFA).containsEntry("platform_permissions", List.of("platform.catalog.read"))
        .containsEntry("store_id", "store_a").containsEntry("store_permissions", List.of("order.read", "payment.read"));
    assertThat(claims).doesNotContainKeys("email", "sub", "roles");
    logs.assertLogged(Severity.INFO, TokenClaimsService.class.getName(), "sso.claims.built identity=");
  }

  @Test
  void withoutTheMfaStepPlatformCodesAreEmptyEvenWithAnEnabledFactor() {
    resolved = new ResolvedPermissions("ident_1", Map.of(), List.of("platform.catalog.read"));
    mfa = true;

    Map<String, Object> claims = service.accessTokenClaims("ident_1", null);

    assertThat(claims).containsEntry("amr", List.of("fed")).containsEntry("acr", TokenClaimsContract.ACR_FEDERATED)
        .containsEntry("mfa_enabled", true).containsEntry("platform_permissions", List.of());
  }

  @Test
  void severalStoresWithoutARequestMeansNoActiveStore() {
    resolved = new ResolvedPermissions("ident_1", Map.of("a", List.of("order.read"), "b", List.of("order.read")), List.of());

    Map<String, Object> claims = service.accessTokenClaims("ident_1", null);

    assertThat(claims).doesNotContainKeys("store_id", "store_permissions").containsEntry("mfa_enabled", false)
        .containsEntry("platform_permissions", List.of());
  }

  @Test
  void aRequestedStoreSwitchesTheActiveStore() {
    resolved = new ResolvedPermissions("ident_1", Map.of("a", List.of("order.read"), "b", List.of("catalog.read")), List.of());

    Map<String, Object> claims = service.accessTokenClaims("ident_1", "b");

    assertThat(claims).containsEntry("store_id", "b").containsEntry("store_permissions", List.of("catalog.read"));
  }

  @Test
  void aStoreOfAnotherPersonIsRefusedAndWarned() {
    resolved = new ResolvedPermissions("ident_1", Map.of("a", List.of("order.read")), List.of());

    assertThatThrownBy(() -> service.accessTokenClaims("ident_1", "b")).isInstanceOf(InvalidActiveStoreException.class);
    logs.assertLogged(Severity.WARNING, TokenClaimsService.class.getName(), "sso.claims.store_refused identity=");
    logs.assertNotContains("store_id=b");
  }

  @Test
  void aMalformedStoreIdIsRefusedBeforeAnyLookup() {
    for (String bad : List.of("", "a b", "a/b", "x".repeat(129), "<script>")) {
      assertThatThrownBy(() -> service.accessTokenClaims("ident_1", bad)).isInstanceOf(InvalidActiveStoreException.class);
    }
  }

  @Test
  void theLargestPossibleTokenStaysUnderTheByteBudget() throws Exception {
    List<String> allStore = Arrays.stream(StorePermission.values()).map(StorePermission::code).sorted().toList();
    List<String> allPlatform = Arrays.stream(PlatformPermission.values()).map(PlatformPermission::code).sorted().toList();
    resolved = new ResolvedPermissions("ident_1", Map.of("store_" + UUID.randomUUID(), allStore), allPlatform);
    mfa = true;
    // Several account holders (one per provider identity), 36-character ids.
    holders = java.util.stream.IntStream.range(0, 4).mapToObj(i -> UUID.randomUUID().toString()).sorted().toList();
    Map<String, Object> claims = service.accessTokenClaims("ident_1", null);

    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder().issuer("https://iam.example.com")
        .subject("ident_" + UUID.randomUUID()).audience("admin-webapp-" + UUID.randomUUID())
        .issueTime(Date.from(Instant.now())).notBeforeTime(Date.from(Instant.now()))
        .expirationTime(Date.from(Instant.now().plusSeconds(300))).jwtID(UUID.randomUUID().toString())
        .claim("scope", "openid profile email");
    claims.forEach(builder::claim);
    SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(UUID.randomUUID().toString())
        .type(com.nimbusds.jose.JOSEObjectType.JWT).build(), builder.build());
    jwt.sign(new RSASSASigner((RSAPrivateKey) generator.generateKeyPair().getPrivate()));

    int bytes = jwt.serialize().getBytes(StandardCharsets.US_ASCII).length;
    assertThat(bytes).as("encoded access token of the largest fixture user").isLessThan(BUDGET_BYTES);
  }
}
