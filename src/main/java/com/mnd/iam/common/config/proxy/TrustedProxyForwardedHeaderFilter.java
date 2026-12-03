package com.mnd.iam.common.config.proxy;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.web.util.matcher.IpAddressMatcher;
import org.springframework.web.filter.ForwardedHeaderFilter;

/**
 * Honours {@code Forwarded} and {@code X-Forwarded-*} only from a trusted reverse proxy (F1, user decision 2026-12-03).
 *
 * <p>The service runs behind a TLS-terminating proxy. Neither strategy of {@code server.forward-headers-strategy} has a
 * trusted-peer list ({@code native} makes Jetty trust every peer, {@code framework} does the same through
 * {@link ForwardedHeaderFilter}), so any client could claim any address (to dodge the per-address rate limits) or claim
 * {@code https}. This subclass is the {@code framework} strategy's filter with a gate in front of it:
 *
 * <ul>
 *   <li>peer not in {@code iam.proxy.trusted-addresses}: every forwarded header is hidden from the rest of the chain;
 *   <li>peer trusted: the client address is the right-most {@code X-Forwarded-For} entry that is not itself a trusted
 *       proxy (a client cannot prepend its way to a chosen address), and scheme, host, port, and prefix come from the
 *       headers through Spring's own filter, so {@code isSecure()} and redirect URLs are right.
 * </ul>
 *
 * With an empty list nobody is trusted, which is the default outside dev.
 */
public class TrustedProxyForwardedHeaderFilter extends ForwardedHeaderFilter {

  private static final Logger log = LoggerFactory.getLogger(TrustedProxyForwardedHeaderFilter.class);

  private static final Pattern IPV4 = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");
  private static final Pattern IPV6 = Pattern.compile("[0-9a-fA-F:.]{2,45}");
  private static final String FORWARDED_FOR = "X-Forwarded-For";
  private static final Set<String> FORWARDED_HEADERS = Set.of("forwarded", "x-forwarded-for", "x-forwarded-proto",
      "x-forwarded-host", "x-forwarded-port", "x-forwarded-prefix", "x-forwarded-ssl");

  private final List<IpAddressMatcher> trusted;

  public TrustedProxyForwardedHeaderFilter(List<String> trustedAddresses) {
    this.trusted = trustedAddresses.stream().map(TrustedProxyForwardedHeaderFilter::matcher).toList();
  }

  /** Validates one entry (a literal address or a CIDR block); never resolves a name. */
  static IpAddressMatcher matcher(String entry) {
    String address = entry.contains("/") ? entry.substring(0, entry.indexOf('/')) : entry;
    if (!isLiteral(address)) {
      throw new IllegalArgumentException("iam.proxy.trusted-addresses: not an IP address or CIDR block: " + entry);
    }
    return new IpAddressMatcher(entry);
  }

  static boolean isLiteral(String value) {
    return IPV4.matcher(value).matches() || (value.contains(":") && IPV6.matcher(value).matches());
  }

  boolean isTrusted(String address) {
    if (address == null || !isLiteral(address)) {
      return false;
    }
    for (IpAddressMatcher m : trusted) {
      try {
        if (m.matches(address)) {
          return true;
        }
      } catch (IllegalArgumentException e) {
        return false;
      }
    }
    return false;
  }

  @Override
  protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    String peer = request.getRemoteAddr();
    if (!isTrusted(peer)) {
      if (log.isDebugEnabled() && request.getHeader(FORWARDED_FOR) != null) {
        log.debug("proxy.forwarded_headers.ignored: peer is not a trusted proxy");
      }
      chain.doFilter(new HiddenForwardedHeadersRequest(request), response);
      return;
    }
    // Spring's filter also derives an address from the headers (the left-most one); ours is applied on top of it.
    String client = clientAddress(request, peer);
    super.doFilterInternal(request, response,
        (req, res) -> chain.doFilter(new ClientAddressRequest((HttpServletRequest) req, client), res));
  }

  /** Right-most {@code X-Forwarded-For} entry that is not a trusted proxy; the peer when the header is unusable. */
  String clientAddress(HttpServletRequest request, String peer) {
    Enumeration<String> values = request.getHeaders(FORWARDED_FOR);
    if (values == null || !values.hasMoreElements()) {
      return peer;
    }
    List<String> entries = Collections.list(values).stream().flatMap(v -> java.util.Arrays.stream(v.split(",")))
        .map(String::trim).filter(s -> !s.isEmpty()).toList();
    for (int i = entries.size() - 1; i >= 0; i--) {
      String entry = entries.get(i);
      if (!isLiteral(entry)) {
        log.info("proxy.forwarded_for.malformed: the header is ignored, the proxy's own address is used");
        return peer;
      }
      if (!isTrusted(entry)) {
        return entry;
      }
    }
    return entries.get(0);
  }

  private static final class ClientAddressRequest extends HttpServletRequestWrapper {
    private final String address;

    ClientAddressRequest(HttpServletRequest request, String address) {
      super(request);
      this.address = address;
    }

    @Override
    public String getRemoteAddr() {
      return address;
    }

    @Override
    public String getRemoteHost() {
      return address;
    }
  }

  private static final class HiddenForwardedHeadersRequest extends HttpServletRequestWrapper {
    HiddenForwardedHeadersRequest(HttpServletRequest request) {
      super(request);
    }

    private static boolean hidden(String name) {
      return name != null && FORWARDED_HEADERS.contains(name.toLowerCase(Locale.ROOT));
    }

    @Override
    public String getHeader(String name) {
      return hidden(name) ? null : super.getHeader(name);
    }

    @Override
    public Enumeration<String> getHeaders(String name) {
      return hidden(name) ? Collections.emptyEnumeration() : super.getHeaders(name);
    }

    @Override
    public Enumeration<String> getHeaderNames() {
      return Collections.enumeration(Collections.list(super.getHeaderNames()).stream().filter(n -> !hidden(n)).toList());
    }
  }
}
