package com.mnd.iam.domain.authentication.config;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Zalo's own OAuth2 flow for the web (E03-T13; Zalo Open API v4, not the Mini App exchange of ADR-006): the code is
 * exchanged with {@code POST {oauth}/v4/access_token} (form: {@code app_id}, {@code code}, {@code grant_type},
 * {@code code_verifier}; header {@code secret_key}), and the user id read with {@code GET {graph}/v2.0/me?fields=id}
 * (header {@code access_token}). Zalo can answer HTTP 200 with an {@code error} member, so the body is checked.
 * Connect 2 s, read 3 s, no retry, no redirects. Failures are {@link OAuth2AuthenticationException}s carrying only a
 * fixed error code: never the provider's text, a token, a code, or the secret. Needs credentials: host-only against
 * the real Zalo.
 */
final class ZaloWebClient {

  static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(2);
  static final Duration READ_TIMEOUT = Duration.ofSeconds(3);

  private final HttpClient http = HttpClient.newBuilder().connectTimeout(CONNECT_TIMEOUT)
      .followRedirects(HttpClient.Redirect.NEVER).build();
  private final String appId;
  private final String secretKey;
  private final URI tokenUri;
  private final URI userUri;
  private final JsonMapper json;

  ZaloWebClient(UpstreamAdapterSettings.ZaloWeb settings, JsonMapper json) {
    this.appId = settings.appId();
    this.secretKey = settings.secretKey();
    this.tokenUri = URI.create(trim(settings.oauthBaseUrl()) + "/v4/access_token");
    this.userUri = URI.create(trim(settings.graphBaseUrl()) + "/v2.0/me?fields=id");
    this.json = json;
  }

  /** The access token for an authorization code. */
  String exchange(String code, String codeVerifier) {
    Map<String, String> form = new LinkedHashMap<>();
    form.put("app_id", appId);
    form.put("code", code);
    form.put("grant_type", "authorization_code");
    if (codeVerifier != null) {
      form.put("code_verifier", codeVerifier);
    }
    String body = form.entrySet().stream()
        .map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
            + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
        .collect(Collectors.joining("&"));
    JsonNode answer = send(HttpRequest.newBuilder(tokenUri).timeout(READ_TIMEOUT)
        .header("Content-Type", "application/x-www-form-urlencoded").header("secret_key", secretKey)
        .POST(HttpRequest.BodyPublishers.ofString(body)).build(), "invalid_token_response");
    String token = answer.path("access_token").asString("");
    if (token.isBlank()) {
      throw failure("invalid_token_response");
    }
    return token;
  }

  /** The Zalo user id of an access token. */
  String userId(String accessToken) {
    JsonNode answer = send(HttpRequest.newBuilder(userUri).timeout(READ_TIMEOUT).header("access_token", accessToken)
        .GET().build(), "invalid_user_info_response");
    String id = answer.path("id").asString("");
    if (id.isBlank()) {
      throw failure("invalid_user_info_response");
    }
    return id;
  }

  private JsonNode send(HttpRequest request, String code) {
    try {
      HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
      if (response.statusCode() / 100 != 2) {
        throw failure(code);
      }
      JsonNode body = json.readTree(response.body());
      JsonNode error = body.path("error");
      if (!error.isMissingNode() && !error.isNull() && error.asInt(-1) != 0) {
        throw failure(code);
      }
      return body;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw failure(code);
    } catch (IOException | RuntimeException e) {
      if (e instanceof OAuth2AuthenticationException oauth) {
        throw oauth;
      }
      throw failure(code);
    }
  }

  private static OAuth2AuthenticationException failure(String code) {
    return new OAuth2AuthenticationException(new OAuth2Error(code));
  }

  private static String trim(String base) {
    return base.endsWith("/") ? base.substring(0, base.length() - 1) : base;
  }
}
