package com.mnd.iam.domain.sso.service;

import java.net.InetAddress;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

/**
 * What a registered client must look like before this service stores it (E03-T04). Pure rules; the
 * registered-client repository applies them on every save.
 *
 * <ul>
 *   <li>Grants only {@code authorization_code}, {@code refresh_token}, {@code client_credentials}.
 *   <li>Authorization-code clients register at least one redirect URI, each an exact absolute URI
 *       without fragment or wildcard: {@code https}; or a loopback IP literal over {@code http} (RFC
 *       8252 §7.3, native apps); or a private-use scheme with a dot (RFC 8252 §7.1); or, outside
 *       {@code prod}, {@code http://localhost}.
 *   <li>Post-logout redirect URIs follow the same rules as redirect URIs.
 *   <li>PKCE is required for every authorization-code client (public clients always; confidential
 *       ones by this policy, OAuth 2.1).
 *   <li>A public client (no secret) cannot use {@code client_credentials}.
 *   <li>Access tokens live at most {@code maxAccessTokenTtl} (signing-key retention minus clock skew,
 *       E03-T02 F35); refresh tokens at most 30 days and always rotate ({@code reuseRefreshTokens}
 *       false, so reuse can be detected).
 * </ul>
 */
public final class ClientPolicy {

  /** Longest refresh-token lifetime. confirmed by user decision 2026-12-03: 30 days. */
  public static final Duration MAX_REFRESH_TOKEN_TTL = Duration.ofDays(30);

  /** Resource servers accept tokens this long after expiry (Spring Security's default clock skew). */
  public static final Duration CLOCK_SKEW = Duration.ofSeconds(60);

  private static final Set<AuthorizationGrantType> GRANTS = Set.of(AuthorizationGrantType.AUTHORIZATION_CODE,
      AuthorizationGrantType.REFRESH_TOKEN, AuthorizationGrantType.CLIENT_CREDENTIALS, AuthorizationGrantType.TOKEN_EXCHANGE);

  private final Duration maxAccessTokenTtl;
  private final boolean prod;

  public ClientPolicy(Duration maxAccessTokenTtl, boolean prod) {
    this.maxAccessTokenTtl = maxAccessTokenTtl;
    this.prod = prod;
  }

  /** The longest access-token lifetime a client may have for a key retention. */
  public static Duration maxAccessTokenTtl(Duration retiredRetention) {
    Duration bound = retiredRetention.minus(CLOCK_SKEW);
    return bound.compareTo(Duration.ofHours(1)) > 0 ? Duration.ofHours(1) : bound;
  }

  /** Every violation, empty when the client is acceptable. */
  public List<String> violations(RegisteredClient client) {
    List<String> problems = new ArrayList<>();
    Set<AuthorizationGrantType> grants = client.getAuthorizationGrantTypes();
    if (grants.isEmpty()) {
      problems.add("no authorization grant type");
    }
    for (AuthorizationGrantType grant : grants) {
      if (!GRANTS.contains(grant)) {
        problems.add("grant type '" + grant.getValue() + "' is not allowed");
      }
    }
    boolean isPublic = client.getClientAuthenticationMethods().contains(ClientAuthenticationMethod.NONE);
    if (isPublic && client.getClientSecret() != null) {
      problems.add("a public client has no secret");
    }
    if (!isPublic && client.getClientSecret() == null) {
      problems.add("a confidential client needs a secret");
    }
    // The Zalo Mini App exchange (ADR-006 D2): a public client with this one grant, no redirect URIs, no refresh token.
    if (grants.contains(AuthorizationGrantType.TOKEN_EXCHANGE)) {
      if (grants.size() != 1) {
        problems.add("a token-exchange client has no other grant");
      }
      if (!isPublic) {
        problems.add("a token-exchange client is public (the Zalo token is the credential)");
      }
    }
    boolean code = grants.contains(AuthorizationGrantType.AUTHORIZATION_CODE);
    if (code) {
      if (client.getRedirectUris().isEmpty()) {
        problems.add("an authorization-code client needs a redirect URI");
      }
      client.getRedirectUris().forEach(uri -> redirectProblem(uri).ifPresent(problems::add));
      if (!client.getClientSettings().isRequireProofKey()) {
        problems.add("an authorization-code client must require PKCE");
      }
    } else if (!client.getRedirectUris().isEmpty()) {
      problems.add("only an authorization-code client has redirect URIs");
    }
    // Where logout may send the browser back: the same exactness as a redirect URI (an open redirect otherwise).
    client.getPostLogoutRedirectUris().forEach(uri -> redirectProblem(uri)
        .map(problem -> problem.replace("redirect URI", "post-logout redirect URI")).ifPresent(problems::add));
    if (isPublic && grants.contains(AuthorizationGrantType.CLIENT_CREDENTIALS)) {
      problems.add("a public client cannot use client_credentials");
    }
    if (grants.contains(AuthorizationGrantType.REFRESH_TOKEN) && !code) {
      problems.add("the refresh_token grant needs the authorization_code grant");
    }
    Duration access = client.getTokenSettings().getAccessTokenTimeToLive();
    if (access.isZero() || access.isNegative() || access.compareTo(maxAccessTokenTtl) > 0) {
      problems.add("access token lifetime must be positive and at most " + maxAccessTokenTtl);
    }
    if (grants.contains(AuthorizationGrantType.REFRESH_TOKEN)) {
      Duration refresh = client.getTokenSettings().getRefreshTokenTimeToLive();
      if (refresh.isZero() || refresh.isNegative() || refresh.compareTo(MAX_REFRESH_TOKEN_TTL) > 0) {
        problems.add("refresh token lifetime must be positive and at most " + MAX_REFRESH_TOKEN_TTL);
      }
      if (client.getTokenSettings().isReuseRefreshTokens()) {
        problems.add("refresh tokens must rotate (reuseRefreshTokens=false)");
      }
    }
    return problems;
  }

  private java.util.Optional<String> redirectProblem(String raw) {
    URI uri;
    try {
      uri = new URI(raw);
    } catch (java.net.URISyntaxException e) {
      return java.util.Optional.of("redirect URI is not a valid URI");
    }
    String shown = com.mnd.iam.common.logging.LogSafe.id(raw);
    if (!uri.isAbsolute() || uri.getRawFragment() != null || raw.contains("*") || raw.isBlank()) {
      return java.util.Optional.of("redirect URI '" + shown + "' must be absolute, exact, and without fragment");
    }
    String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
    if ("https".equals(scheme)) {
      return uri.getHost() == null || uri.getRawUserInfo() != null
          ? java.util.Optional.of("redirect URI '" + shown + "' needs a host and no user info")
          : java.util.Optional.empty();
    }
    if ("http".equals(scheme)) {
      String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
      if (isLoopbackLiteral(host) || (!prod && host.equals("localhost"))) {
        return java.util.Optional.empty();
      }
      return java.util.Optional.of("redirect URI '" + shown + "' must use https (http only for a loopback IP"
          + (prod ? "" : " or localhost") + ")");
    }
    if (scheme.equals("javascript") || scheme.equals("data") || scheme.equals("file") || scheme.equals("vbscript")
        || !scheme.contains(".")) {
      return java.util.Optional.of("redirect URI '" + shown + "' must use https or a private-use scheme with a dot");
    }
    return java.util.Optional.empty();
  }

  private static boolean isLoopbackLiteral(String host) {
    String h = host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
    if (!h.matches("[0-9.]+") && !h.contains(":")) {
      return false;
    }
    try {
      return InetAddress.getByName(h).isLoopbackAddress();
    } catch (java.net.UnknownHostException e) {
      return false;
    }
  }
}
