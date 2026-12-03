package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.common.logging.SeverityMarkers;
import java.net.InetAddress;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.core.env.Environment;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.stereotype.Component;

/**
 * ADR-002 D4: with the {@code prod} profile no upstream provider may be named {@code mock} or sit on
 * a loopback, private, or {@code localhost} address. Checked once at startup; failing stops the
 * service ({@code ERROR} per problem, {@code CRITICAL sso.startup.failed}).
 */
@Component
public class UpstreamProviderGuard implements SmartInitializingSingleton {

  private static final Logger log = LoggerFactory.getLogger(UpstreamProviderGuard.class);

  private final ObjectProvider<ClientRegistrationRepository> registrations;
  private final boolean prod;

  public UpstreamProviderGuard(ObjectProvider<ClientRegistrationRepository> registrations, Environment environment) {
    this.registrations = registrations;
    this.prod = environment.matchesProfiles("prod");
  }

  @Override
  public void afterSingletonsInstantiated() {
    ClientRegistrationRepository repository = registrations.getIfAvailable();
    List<ClientRegistration> all = new ArrayList<>();
    if (repository instanceof Iterable<?> items) {
      items.forEach(item -> all.add((ClientRegistration) item));
    }
    verify(all, prod);
  }

  /** @throws IllegalStateException when the configuration is refused */
  static void verify(List<ClientRegistration> registrations, boolean prod) {
    log.debug("auth.upstream.verify.start providers={} prod={}", registrations.size(), prod);
    List<String> problems = prod ? problems(registrations) : List.of();
    if (!problems.isEmpty()) {
      problems.forEach(problem -> log.error("auth.startup.problem detail=\"{}\"", problem));
      log.error(SeverityMarkers.CRITICAL,
          "auth.startup.failed problems={} reason=invalidUpstreamProvider action=fixAndRestart", problems.size());
      throw new IllegalStateException("Upstream provider configuration is invalid: " + String.join("; ", problems));
    }
    log.info("auth.upstream.configured providers={} prod={}", registrations.size(), prod);
  }

  static List<String> problems(List<ClientRegistration> registrations) {
    List<String> problems = new ArrayList<>();
    for (ClientRegistration registration : registrations) {
      String id = LogSafe.id(registration.getRegistrationId());
      if ("mock".equalsIgnoreCase(registration.getRegistrationId())) {
        problems.add("upstream provider '" + id + "' is a development provider and is refused with the prod profile");
      }
      // E06-T01: Spring turns a missing secret into a "none" client, which the upstream refuses at the first sign-in.
      if (registration.getClientSecret() == null || registration.getClientSecret().isBlank()) {
        problems.add("upstream provider '" + id + "' has no client-secret (spring.security.oauth2.client.registration."
            + registration.getRegistrationId() + ".client-secret)");
      }
      ClientRegistration.ProviderDetails details = registration.getProviderDetails();
      String[] uris = {details.getIssuerUri(), details.getAuthorizationUri(), details.getTokenUri(),
          details.getJwkSetUri(), details.getUserInfoEndpoint().getUri()};
      for (String uri : uris) {
        if (uri != null && isLocal(uri)) {
          problems.add("upstream provider '" + id + "' uses a loopback or private address, which is refused with "
              + "the prod profile");
          break;
        }
      }
    }
    return problems;
  }

  /** Loopback, private, link-local, or unique-local address literals and {@code localhost}-style names. */
  static boolean isLocal(String uri) {
    String host;
    try {
      host = URI.create(uri).getHost();
    } catch (IllegalArgumentException e) {
      return true; // unparseable: refuse
    }
    if (host == null) {
      return true;
    }
    String h = host.toLowerCase(Locale.ROOT);
    if (h.startsWith("[") && h.endsWith("]")) {
      h = h.substring(1, h.length() - 1);
    }
    if (h.equals("localhost") || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) {
      return true;
    }
    if (!h.matches("[0-9.]+") && !h.contains(":")) {
      return false; // a public-looking name: no DNS lookup at startup
    }
    try {
      InetAddress address = InetAddress.getByName(h); // a literal only: no lookup
      return address.isLoopbackAddress() || address.isSiteLocalAddress() || address.isLinkLocalAddress()
          || address.isAnyLocalAddress() || (address.getAddress().length == 16 && (address.getAddress()[0] & 0xfe) == 0xfc);
    } catch (java.net.UnknownHostException e) {
      return true;
    }
  }
}
