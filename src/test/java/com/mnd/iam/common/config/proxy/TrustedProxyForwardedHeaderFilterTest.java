package com.mnd.iam.common.config.proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

/** F1: the client address and scheme come from forwarded headers only when the peer is a trusted proxy. */
@Tag("common")
class TrustedProxyForwardedHeaderFilterTest {

  private static MockHttpServletRequest request(String peer) {
    MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/token");
    request.setRemoteAddr(peer);
    request.setScheme("http");
    request.setServerName("iam.internal");
    request.setServerPort(8081);
    return request;
  }

  /** Runs the filter and returns what the rest of the chain saw. */
  private static HttpServletRequest seen(TrustedProxyForwardedHeaderFilter filter, MockHttpServletRequest request)
      throws Exception {
    AtomicReference<HttpServletRequest> seen = new AtomicReference<>();
    filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain(new jakarta.servlet.http.HttpServlet() {
      @Override
      protected void service(HttpServletRequest req, jakarta.servlet.http.HttpServletResponse res) {
        seen.set(req);
      }
    }));
    return seen.get();
  }

  @Test
  void headersFromAnUntrustedPeerAreIgnored() throws Exception {
    var filter = new TrustedProxyForwardedHeaderFilter(List.of("10.0.0.0/8"));
    MockHttpServletRequest request = request("203.0.113.9");
    request.addHeader("X-Forwarded-For", "1.2.3.4");
    request.addHeader("X-Forwarded-Proto", "https");
    request.addHeader("X-Forwarded-Host", "evil.example");
    request.addHeader("Forwarded", "for=1.2.3.4;proto=https");

    HttpServletRequest chainRequest = seen(filter, request);

    assertThat(chainRequest.getRemoteAddr()).isEqualTo("203.0.113.9");
    assertThat(chainRequest.isSecure()).isFalse();
    assertThat(chainRequest.getServerName()).isEqualTo("iam.internal");
    assertThat(chainRequest.getHeader("X-Forwarded-For")).isNull();
    assertThat(chainRequest.getHeader("forwarded")).isNull();
    assertThat(java.util.Collections.list(chainRequest.getHeaderNames())).noneMatch(n -> n.toLowerCase().startsWith("x-forwarded"));
  }

  @Test
  void withNoTrustedProxyNothingIsHonoured() throws Exception {
    var filter = new TrustedProxyForwardedHeaderFilter(List.of());
    MockHttpServletRequest request = request("127.0.0.1");
    request.addHeader("X-Forwarded-For", "1.2.3.4");
    request.addHeader("X-Forwarded-Proto", "https");

    HttpServletRequest chainRequest = seen(filter, request);

    assertThat(chainRequest.getRemoteAddr()).isEqualTo("127.0.0.1");
    assertThat(chainRequest.isSecure()).isFalse();
  }

  @Test
  void aTrustedProxyHeaderIsHonoured() throws Exception {
    var filter = new TrustedProxyForwardedHeaderFilter(List.of("10.0.0.0/8"));
    MockHttpServletRequest request = request("10.1.2.3");
    request.addHeader("X-Forwarded-For", "198.51.100.7");
    request.addHeader("X-Forwarded-Proto", "https");
    request.addHeader("X-Forwarded-Host", "iam.example.com");

    HttpServletRequest chainRequest = seen(filter, request);

    assertThat(chainRequest.getRemoteAddr()).isEqualTo("198.51.100.7");
    assertThat(chainRequest.isSecure()).isTrue();
    assertThat(chainRequest.getScheme()).isEqualTo("https");
    assertThat(chainRequest.getServerName()).isEqualTo("iam.example.com");
  }

  @Test
  void aClientCannotPrependAnAddressToTheChain() throws Exception {
    var filter = new TrustedProxyForwardedHeaderFilter(List.of("10.0.0.0/8"));
    MockHttpServletRequest request = request("10.1.2.3");
    // The client sent "9.9.9.9"; the outer proxy appended the real peer 198.51.100.7, an inner trusted hop 10.9.9.9.
    request.addHeader("X-Forwarded-For", "9.9.9.9, 198.51.100.7, 10.9.9.9");

    assertThat(seen(filter, request).getRemoteAddr()).isEqualTo("198.51.100.7");
  }

  @Test
  void aMalformedChainFallsBackToThePeer() throws Exception {
    var filter = new TrustedProxyForwardedHeaderFilter(List.of("10.0.0.0/8"));
    MockHttpServletRequest request = request("10.1.2.3");
    request.addHeader("X-Forwarded-For", "not-an-address");

    assertThat(seen(filter, request).getRemoteAddr()).isEqualTo("10.1.2.3");
  }

  @Test
  void ipv6EntriesAndLiteralAddressesWork() throws Exception {
    var filter = new TrustedProxyForwardedHeaderFilter(List.of("::1", "127.0.0.1"));
    MockHttpServletRequest request = request("::1");
    request.addHeader("X-Forwarded-For", "2001:db8::5");

    assertThat(seen(filter, request).getRemoteAddr()).isEqualTo("2001:db8::5");
  }

  @Test
  void aBadConfigurationEntryIsRefused() {
    assertThatThrownBy(() -> new TrustedProxyForwardedHeaderFilter(List.of("proxy.example.com")))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("iam.proxy.trusted-addresses");
    assertThatThrownBy(() -> new TrustedProxyForwardedHeaderFilter(List.of("10.0.0.0/33")))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
