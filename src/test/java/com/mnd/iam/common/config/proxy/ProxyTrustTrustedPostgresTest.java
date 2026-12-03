package com.mnd.iam.common.config.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import com.mnd.iam.testsupport.PostgresTestConfiguration;
import com.mnd.iam.testsupport.RequiresDocker;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;

/**
 * F1 over real HTTP, the peer being this machine's loopback address: trusted list "127.0.0.1,::1". Token limit 2 per hour, and
 * each request claims a different client address in {@code X-Forwarded-For}.
 */
@Tag("postgres")
@RequiresDocker
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
    "iam.rate-limit.enabled=true", "iam.rate-limit.token.limit=2", "iam.rate-limit.token.window=PT7M17S",
    "iam.proxy.trusted-addresses=127.0.0.1,::1"})
@Import(PostgresTestConfiguration.class)
class ProxyTrustTrustedPostgresTest {

  @LocalServerPort int port;

  @Test
  void clientAddressHonouredFromATrustedProxy() throws Exception {
    // The port's counters are shared with other contexts only by (rule, address digest): the spoofed values are unique
    // to this class, and the loopback bucket is fresh per distinct window start, so count only 429s.
    var statuses = ProxyTrustSupport.tokenPosts(port, 4);
    long limited = statuses.stream().filter(s -> s == 429).count();
    // Each request is a different client behind the trusted proxy: none reaches the limit of 2.
    assertThat(limited).isZero();
  }
}
