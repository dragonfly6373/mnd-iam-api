package com.mnd.iam.domain.apikey.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.domain.apikey.dto.ApiKeyType;
import java.util.Base64;
import org.junit.jupiter.api.Test;

/**
 * Digest and credential-shape parity with store-api (vectors from
 * IAM-REQ-2026-12-03-api-key-test-vector.ANSWER; throw-away keys produced by store-api's own ApiKeyService).
 */
class ApiKeyDigestParityTest {

  private static final String ID1 = "340ed4f7-dec0-4dd3-bf3d-f5163c388d0b";
  private static final String SECRET1 = "EAkkRy7X9TUKurBSTA04yWniClaaUMwOsYNErP0fR0I";
  private static final String SALT1 = "Wb1vposIAzrn2zMth3COEg";
  private static final String TOKEN1 = "VbXpYW8_Jwn7mcinkOOqcqNdZQkFNzEPGVonuOzyPiw";

  private static final String ID2 = "e44fdc6d-3954-446d-b627-2b8dad7f69a7";
  private static final String SECRET2 = "CS1rFzRjBNEGMvDo4Rip53nNVmfL3izoWDaugsmra7c";
  private static final String SALT2 = "GIDmkc9lIhUOnhM27JR4Zg";
  private static final String TOKEN2 = "BWIvGNIliLTIHq-ePm9qW3CT-fC1iyZuEs_jP_jjFLM";

  @Test
  void digestMatchesStoreApiVectors() {
    assertThat(ApiKeyService.digest(Base64.getUrlDecoder().decode(SALT1), SECRET1)).isEqualTo(TOKEN1);
    assertThat(ApiKeyService.digest(Base64.getUrlDecoder().decode(SALT2), SECRET2)).isEqualTo(TOKEN2);
  }

  @Test
  void credentialsParseAtTheFirstTwoUnderscores() {
    var p1 = ApiKeyService.Parsed.of("pk_" + ID1 + "_" + SECRET1);
    assertThat(p1).isEqualTo(new ApiKeyService.Parsed(ApiKeyType.PUBLISHABLE, ID1, SECRET1));
    var p2 = ApiKeyService.Parsed.of("sk_" + ID2 + "_" + SECRET2);
    assertThat(p2).isEqualTo(new ApiKeyService.Parsed(ApiKeyType.SECRET, ID2, SECRET2));
  }

  @Test
  void aSecretContainingUnderscoresIsKeptWhole() {
    String secret = "a_b_c_defghijklmnopqrstuvwxyzABCDEFGHIJKLMN"; // 43 characters
    assertThat(secret).hasSize(43);
    var parsed = ApiKeyService.Parsed.of("sk_" + ID1 + "_" + secret);
    assertThat(parsed).isNotNull();
    assertThat(parsed.id()).isEqualTo(ID1);
    assertThat(parsed.secret()).isEqualTo(secret);
  }

  @Test
  void malformedCredentialsAreRejected() {
    assertThat(ApiKeyService.Parsed.of("pk_" + ID1 + "_short")).isNull();
    assertThat(ApiKeyService.Parsed.of("xx_" + ID1 + "_" + SECRET1)).isNull();
    assertThat(ApiKeyService.Parsed.of("pk__" + SECRET1)).isNull();
    assertThat(ApiKeyService.Parsed.of(null)).isNull();
  }
}
