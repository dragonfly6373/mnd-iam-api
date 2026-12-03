package com.mnd.iam.domain.authentication.config;

import java.util.ArrayList;
import java.util.List;
import org.springframework.core.env.Environment;

/**
 * Settings of the two upstream adapters that Spring's property-based client registrations cannot express (E03-T12
 * Apple, E03-T13 Zalo web). Values come only from the environment (names in {@code .env.example}); nothing is
 * defaulted except the public base URLs. A provider is <em>configured</em> when every required value is set; some set
 * and some missing is <em>half-configured</em>, which stops startup (an operator mistake, in every profile).
 */
record UpstreamAdapterSettings(Apple apple, ZaloWeb zaloWeb) {

  static final String APPLE = "apple";
  static final String ZALO = "zalo";

  /** Apple Sign in with Apple; {@code privateKey} is the team's ES256 key (PKCS#8, PEM or bare Base64). */
  record Apple(String clientId, String teamId, String keyId, String privateKey, String baseUrl) {
    @Override
    public String toString() {
      return "Apple[clientId=" + clientId + ", baseUrl=" + baseUrl + "]"; // never the key
    }
  }

  /** Zalo's own web OAuth2 (not the Mini App exchange). */
  record ZaloWeb(String appId, String secretKey, String oauthBaseUrl, String graphBaseUrl) {
    @Override
    public String toString() {
      return "ZaloWeb[appId=" + appId + "]"; // never the secret
    }
  }

  static UpstreamAdapterSettings from(Environment env) {
    return new UpstreamAdapterSettings(
        new Apple(text(env, "iam.upstream.apple.client-id"), text(env, "iam.upstream.apple.team-id"),
            text(env, "iam.upstream.apple.key-id"), text(env, "iam.upstream.apple.private-key"),
            text(env, "iam.upstream.apple.base-url", "https://appleid.apple.com")),
        new ZaloWeb(text(env, "iam.upstream.zalo-web.app-id"), text(env, "iam.upstream.zalo-web.secret-key"),
            text(env, "iam.upstream.zalo-web.oauth-base-url", "https://oauth.zaloapp.com"),
            text(env, "iam.upstream.zalo-web.graph-base-url", "https://graph.zalo.me")));
  }

  boolean appleConfigured() {
    return missingApple().isEmpty();
  }

  boolean zaloConfigured() {
    return missingZalo().isEmpty();
  }

  boolean anyConfigured() {
    return appleConfigured() || zaloConfigured();
  }

  /** The variable names of a half-configured provider that are missing; empty when none or all are set. */
  List<String> halfConfiguredProblems() {
    List<String> problems = new ArrayList<>();
    List<String> apple = missingApple();
    if (!apple.isEmpty() && apple.size() < 4) {
      problems.add("Apple sign-in is half-configured; missing " + String.join(", ", apple));
    }
    List<String> zalo = missingZalo();
    if (!zalo.isEmpty() && zalo.size() < 2) {
      problems.add("Zalo web sign-in is half-configured; missing " + String.join(", ", zalo));
    }
    return problems;
  }

  private List<String> missingApple() {
    List<String> missing = new ArrayList<>();
    if (apple.clientId().isBlank()) {
      missing.add("IAM_APPLE_CLIENT_ID");
    }
    if (apple.teamId().isBlank()) {
      missing.add("IAM_APPLE_TEAM_ID");
    }
    if (apple.keyId().isBlank()) {
      missing.add("IAM_APPLE_KEY_ID");
    }
    if (apple.privateKey().isBlank()) {
      missing.add("IAM_APPLE_PRIVATE_KEY");
    }
    return missing;
  }

  private List<String> missingZalo() {
    List<String> missing = new ArrayList<>();
    if (zaloWeb.appId().isBlank()) {
      missing.add("IAM_ZALO_WEB_APP_ID");
    }
    if (zaloWeb.secretKey().isBlank()) {
      missing.add("IAM_ZALO_WEB_SECRET_KEY");
    }
    return missing;
  }

  private static String text(Environment env, String name) {
    return text(env, name, "");
  }

  private static String text(Environment env, String name, String fallback) {
    String value = env.getProperty(name);
    return value == null || value.isBlank() ? fallback : value.trim();
  }
}
