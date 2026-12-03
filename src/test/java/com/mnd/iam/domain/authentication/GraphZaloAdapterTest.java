package com.mnd.iam.domain.authentication;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.domain.authentication.dto.ZaloLocation;
import com.mnd.iam.domain.authentication.service.DevZaloAdapter;
import com.mnd.iam.domain.authentication.service.GraphZaloAdapter;
import com.mnd.iam.domain.authentication.service.ZaloException;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

/**
 * E03-T10/T11: the Graph adapter against an in-process fake of Zalo (no credentials, no network beyond loopback). The
 * real Zalo is SKIPPED: host-only (needs Zalo Mini App credentials).
 */
@Tag("authentication")
class GraphZaloAdapterTest {

  private static final String SECRET = "test-only-zalo-secret-key";

  private HttpServer server;
  private final AtomicReference<String> path = new AtomicReference<>();
  private final AtomicReference<com.sun.net.httpserver.Headers> headers = new AtomicReference<>();
  private volatile int status = 200;
  private volatile String body = "{}";
  private GraphZaloAdapter adapter;

  @BeforeEach
  void start() throws Exception {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/", exchange -> {
      path.set(exchange.getRequestURI().toString());
      headers.set(exchange.getRequestHeaders());
      byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(status, bytes.length);
      exchange.getResponseBody().write(bytes);
      exchange.close();
    });
    server.start();
    adapter = new GraphZaloAdapter("http://127.0.0.1:" + server.getAddress().getPort(), SECRET, JsonMapper.builder().build());
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  @Test
  void theUserIdComesFromZaloAndTheRequestCarriesAnAppSecretProof() throws Exception {
    body = "{\"id\":\"zalo-user-42\"}";

    assertThat(adapter.verify("access-123")).isEqualTo("zalo-user-42");

    assertThat(path.get()).isEqualTo("/v2.0/me?fields=id");
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
    String expected = HexFormat.of().formatHex(mac.doFinal("access-123".getBytes(StandardCharsets.UTF_8)));
    assertThat(headers.get().getFirst("appsecret_proof")).isEqualTo(expected);
    assertThat(headers.get().getFirst("access_token")).isEqualTo("access-123");
  }

  @Test
  void aNonZeroErrorWithHttp200IsRefused() {
    body = "{\"error\":-216,\"message\":\"Access token is invalid\"}";
    assertThatThrownBy(() -> adapter.verify("bad")).isInstanceOfSatisfying(ZaloException.class,
        e -> assertThat(e.kind()).isEqualTo(ZaloException.Kind.REFUSED));
  }

  @Test
  void anUnauthorizedStatusIsRefusedAndAServerErrorIsUnavailable() {
    status = 401;
    assertThatThrownBy(() -> adapter.verify("bad")).isInstanceOfSatisfying(ZaloException.class,
        e -> assertThat(e.kind()).isEqualTo(ZaloException.Kind.REFUSED));
    status = 502;
    assertThatThrownBy(() -> adapter.verify("t")).isInstanceOfSatisfying(ZaloException.class,
        e -> assertThat(e.kind()).isEqualTo(ZaloException.Kind.UNAVAILABLE));
  }

  @Test
  void anAnswerWithoutAUserIdOrUnreadableIsUnavailable() {
    body = "{}";
    assertThatThrownBy(() -> adapter.verify("t")).isInstanceOfSatisfying(ZaloException.class,
        e -> assertThat(e.kind()).isEqualTo(ZaloException.Kind.UNAVAILABLE));
    body = "not json";
    assertThatThrownBy(() -> adapter.verify("t")).isInstanceOfSatisfying(ZaloException.class,
        e -> assertThat(e.kind()).isEqualTo(ZaloException.Kind.UNAVAILABLE));
  }

  @Test
  void anUnreachableZaloIsUnavailable() {
    server.stop(0);
    assertThatThrownBy(() -> adapter.verify("t")).isInstanceOfSatisfying(ZaloException.class,
        e -> assertThat(e.kind()).isEqualTo(ZaloException.Kind.UNAVAILABLE));
  }

  @Test
  void locationReadsCoordinatesFromTheDataObjectAndSendsTheSecretKeyHeader() {
    body = "{\"error\":0,\"data\":{\"latitude\":\"21.0285\",\"longitude\":\"105.8542\",\"provider\":\"gps\",\"timestamp\":\"1\"}}";

    ZaloLocation location = adapter.resolve("access", "loc-token");

    assertThat(location.latitude()).isEqualByComparingTo("21.0285");
    assertThat(location.longitude()).isEqualByComparingTo("105.8542");
    assertThat(path.get()).isEqualTo("/v2.0/me/info");
    assertThat(headers.get().getFirst("code")).isEqualTo("loc-token");
    assertThat(headers.get().getFirst("secret_key")).isEqualTo(SECRET);
    assertThat(location.toString()).doesNotContain("21.0285");
  }

  @Test
  void locationOutOfRangeOrMissingIsRefused() {
    body = "{\"error\":0,\"data\":{\"latitude\":\"91\",\"longitude\":\"10\"}}";
    assertThatThrownBy(() -> adapter.resolve("a", "l")).isInstanceOfSatisfying(ZaloException.class,
        e -> assertThat(e.kind()).isEqualTo(ZaloException.Kind.REFUSED));
    body = "{\"error\":0,\"data\":{}}";
    assertThatThrownBy(() -> adapter.resolve("a", "l")).isInstanceOfSatisfying(ZaloException.class,
        e -> assertThat(e.kind()).isEqualTo(ZaloException.Kind.REFUSED));
    body = "{\"error\":-1,\"message\":\"expired\"}";
    assertThatThrownBy(() -> adapter.resolve("a", "l")).isInstanceOfSatisfying(ZaloException.class,
        e -> assertThat(e.kind()).isEqualTo(ZaloException.Kind.REFUSED));
  }

  @Test
  void phoneReadsTheNumberFromTheDataObjectAndRefusesAnErrorOrNoNumber() {
    body = "{\"error\":0,\"data\":{\"number\":\"84901234567\"}}";
    assertThat(adapter.resolvePhone("access", "phone-token")).isEqualTo("84901234567");
    assertThat(headers.get().getFirst("code")).isEqualTo("phone-token");
    assertThat(headers.get().getFirst("secret_key")).isEqualTo(SECRET);
    body = "{\"error\":0,\"data\":{}}";
    assertThatThrownBy(() -> adapter.resolvePhone("a", "p")).isInstanceOfSatisfying(ZaloException.class,
        e -> assertThat(e.kind()).isEqualTo(ZaloException.Kind.REFUSED));
    body = "{\"error\":-1}";
    assertThatThrownBy(() -> adapter.resolvePhone("a", "p")).isInstanceOfSatisfying(ZaloException.class,
        e -> assertThat(e.kind()).isEqualTo(ZaloException.Kind.REFUSED));
  }

  @Test
  void theDevAdapterAcceptsOnlyItsOwnTokenShapes() {
    DevZaloAdapter dev = new DevZaloAdapter();
    assertThat(dev.verify("dev-zalo:abc")).isEqualTo("abc");
    assertThatThrownBy(() -> dev.verify("real-looking-token")).isInstanceOf(ZaloException.class);
    assertThat(dev.resolve("dev-zalo:abc", "dev-loc:21.0,105.8").latitude()).isEqualByComparingTo("21.0");
    assertThatThrownBy(() -> dev.resolve("dev-zalo:abc", "dev-loc:200,5")).isInstanceOf(ZaloException.class);
    assertThatThrownBy(() -> dev.verify("dev-zalo-down")).isInstanceOfSatisfying(ZaloException.class,
        e -> assertThat(e.kind()).isEqualTo(ZaloException.Kind.UNAVAILABLE));
  }
}
