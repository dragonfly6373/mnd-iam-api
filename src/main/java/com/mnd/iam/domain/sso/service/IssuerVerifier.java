package com.mnd.iam.domain.sso.service;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.common.logging.SeverityMarkers;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Checks the configured issuer before the authorization server is built (E03-T01 OD5-A). Without a
 * fixed issuer the module would take it from each request's {@code Host} header. store-api and the
 * admin app compare {@code iss} as an exact string, so one canonical form is required.
 *
 * <p>Rules: absolute {@code http} or {@code https} URI with a host, no user info, query, fragment,
 * or trailing slash. With the {@code prod} profile also {@code https} and not a loopback,
 * wildcard, or {@code localhost} host. The issuer is public, so its value is logged.
 */
public final class IssuerVerifier {

  private static final Logger log = LoggerFactory.getLogger(IssuerVerifier.class);

  private IssuerVerifier() {}

  /**
   * The verified issuer.
   *
   * @throws IllegalStateException on any problem, after one {@code ERROR} line per problem and one
   *     {@code CRITICAL} {@code sso.startup.failed} line
   */
  public static String verify(String issuer, boolean prod) {
    log.debug("sso.issuer.verify.start prod={}", prod);
    List<String> problems = problems(issuer, prod);
    if (!problems.isEmpty()) {
      problems.forEach(problem -> log.error("sso.startup.problem detail=\"{}\"", problem));
      // Startup stops: no client can sign in (CONTEXT §1, CRITICAL).
      log.error(SeverityMarkers.CRITICAL,
          "sso.startup.failed problems={} reason=invalidIssuer action=fixAndRestart", problems.size());
      throw new IllegalStateException("Issuer configuration is invalid: " + String.join("; ", problems));
    }
    log.info("sso.issuer.configured issuer={} prod={}", issuer, prod);
    return issuer;
  }

  static List<String> problems(String issuer, boolean prod) {
    List<String> problems = new ArrayList<>();
    if (issuer == null || issuer.isBlank()) {
      problems.add("IAM_ISSUER_URI (iam.sso.issuer) is not set");
      return problems;
    }
    String shown = LogSafe.id(issuer);
    URI uri;
    try {
      uri = new URI(issuer);
    } catch (URISyntaxException e) {
      problems.add("issuer '" + shown + "' is not a valid URI");
      return problems;
    }
    String scheme = uri.getScheme() == null ? null : uri.getScheme().toLowerCase(Locale.ROOT);
    if (!uri.isAbsolute() || !("http".equals(scheme) || "https".equals(scheme))) {
      problems.add("issuer '" + shown + "' must be an absolute http or https URI");
      return problems;
    }
    if (uri.getHost() == null || uri.getHost().isBlank()) {
      problems.add("issuer '" + shown + "' has no host");
      return problems;
    }
    if (uri.getRawUserInfo() != null) {
      problems.add("issuer '" + shown + "' must not contain user info");
    }
    if (uri.getRawQuery() != null) {
      problems.add("issuer '" + shown + "' must not contain a query");
    }
    if (uri.getRawFragment() != null) {
      problems.add("issuer '" + shown + "' must not contain a fragment");
    }
    if (issuer.endsWith("/")) {
      problems.add("issuer '" + shown + "' must not end with '/'");
    }
    if (!issuer.equals(issuer.strip())) {
      problems.add("issuer '" + shown + "' must not have surrounding whitespace");
    }
    if (prod) {
      if (!"https".equals(scheme)) {
        problems.add("issuer '" + shown + "' must use https with the prod profile");
      }
      if (isLocalHost(uri.getHost())) {
        problems.add("issuer '" + shown + "' must not be a loopback or local host with the prod profile");
      }
    }
    return problems;
  }

  private static boolean isLocalHost(String host) {
    String h = host.toLowerCase(Locale.ROOT);
    if (h.startsWith("[") && h.endsWith("]")) {
      h = h.substring(1, h.length() - 1);
    }
    if (h.equals("localhost") || h.endsWith(".localhost")) {
      return true;
    }
    try {
      // A literal only; never a DNS lookup.
      InetAddress address = InetAddress.ofLiteral(h);
      return address.isLoopbackAddress() || address.isAnyLocalAddress();
    } catch (IllegalArgumentException notAnIpLiteral) {
      return false;
    }
  }
}
