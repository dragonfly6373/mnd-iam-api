package com.mnd.iam.domain.sso.repository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;

/** E03-T01 OD1-A: the keyed digest of token values and the check of its key. */
class TokenDigesterTest {

  private static final String LOGGER = TokenDigester.class.getName();
  private static final String KEY_A = Base64.getEncoder().encodeToString(bytes(32, 1));
  private static final String KEY_B = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes(48, 7));

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Test
  void digestIsDeterministicPerKeyAndDiffersAcrossKeys() {
    TokenDigester a = new TokenDigester(KEY_A);
    TokenDigester b = new TokenDigester(KEY_B);
    byte[] first = a.digest("refresh-token-value");
    assertThat(first).hasSize(TokenDigester.DIGEST_BYTES);
    assertThat(TokenDigester.same(first, a.digest("refresh-token-value"))).isTrue();
    assertThat(TokenDigester.same(first, a.digest("refresh-token-valuf"))).isFalse();
    assertThat(TokenDigester.same(first, b.digest("refresh-token-value"))).isFalse();
    assertThat(TokenDigester.same(first, null)).isFalse();
    logs.assertLogged(Severity.INFO, LOGGER, "sso.token_digest.configured algorithm=HmacSHA256");
    logs.assertNotContains(KEY_A, KEY_B, "refresh-token-value");
  }

  @Test
  void emptyTokenValuesAreRefused() {
    TokenDigester digester = new TokenDigester(KEY_A);
    assertThatThrownBy(() -> digester.digest("")).isInstanceOf(IllegalArgumentException.class);
  }

  @ParameterizedTest
  @NullAndEmptySource
  void missingKeyFailsStartup(String key) {
    assertFails(key, "IAM_TOKEN_DIGEST_KEY (iam.sso.token-digest-key) is not set");
  }

  @Test
  void shortKeyFailsStartup() {
    String shortKey = Base64.getEncoder().encodeToString(bytes(31, 3));
    assertFails(shortKey, "IAM_TOKEN_DIGEST_KEY decodes to 31 bytes; at least 32 are required");
    logs.assertNotContains(shortKey);
  }

  @Test
  void nonBase64KeyFailsStartup() {
    assertFails("not base64 at all!", "IAM_TOKEN_DIGEST_KEY is not valid Base64");
    logs.assertNotContains("not base64 at all!");
  }

  private void assertFails(String key, String problem) {
    assertThatThrownBy(() -> new TokenDigester(key)).isInstanceOf(IllegalStateException.class).hasMessageContaining(problem);
    logs.assertLogged(Severity.ERROR, LOGGER, "sso.startup.problem detail=\"" + problem);
    logs.assertLogged(Severity.CRITICAL, LOGGER, "sso.startup.failed problems=1 reason=invalidTokenDigestKey");
  }

  private static byte[] bytes(int length, int seed) {
    byte[] bytes = new byte[length];
    for (int i = 0; i < length; i++) {
      bytes[i] = (byte) (seed + i * 31);
    }
    return bytes;
  }
}
