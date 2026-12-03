package com.mnd.iam.testsupport;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * An in-process Zalo web OAuth2 (Open API v4) for E03-T13 tests: {@code /v4/permission} (needs {@code app_id},
 * {@code code_challenge}, {@code state}; refuses {@code client_id}), {@code POST /v4/access_token} (header
 * {@code secret_key}, PKCE verifier checked; errors are HTTP 200 with an {@code error} member, as Zalo does), and
 * {@code GET /v2.0/me} (header {@code access_token}). Test-only.
 */
public final class StubZaloWebProvider implements AutoCloseable {

  private final HttpServer server;
  private final String appId;
  private final String secretKey;
  private final Map<String, String> challenges = new ConcurrentHashMap<>(); // code -> challenge
  private final Map<String, String> tokens = new ConcurrentHashMap<>(); // access token -> user id
  private volatile String nextUser = "zalo-user";
  private volatile String lastAuthorizeQuery = "";
  private volatile String lastAccessToken = "";

  public StubZaloWebProvider(String appId, String secretKey) throws IOException {
    this.appId = appId;
    this.secretKey = secretKey;
    this.server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/v4/permission", this::permission);
    server.createContext("/v4/access_token", this::accessToken);
    server.createContext("/v2.0/me", this::me);
    server.start();
  }

  public String baseUrl() {
    return "http://127.0.0.1:" + server.getAddress().getPort();
  }

  public void nextUser(String id) {
    this.nextUser = id;
  }

  public String lastAuthorizeQuery() {
    return lastAuthorizeQuery;
  }

  public String lastAccessToken() {
    return lastAccessToken;
  }

  private void permission(HttpExchange exchange) throws IOException {
    String raw = exchange.getRequestURI().getRawQuery();
    lastAuthorizeQuery = raw == null ? "" : raw;
    Map<String, String> query = form(raw);
    if (!appId.equals(query.get("app_id")) || query.containsKey("client_id") || query.get("code_challenge") == null
        || query.get("state") == null || query.get("redirect_uri") == null) {
      respond(exchange, 400, "{\"error\":-1,\"error_name\":\"bad authorize request\"}");
      return;
    }
    String code = UUID.randomUUID().toString();
    challenges.put(code, query.get("code_challenge"));
    exchange.getResponseHeaders().add("Location", query.get("redirect_uri") + "?code=" + code + "&state="
        + URLEncoder.encode(query.get("state"), StandardCharsets.UTF_8));
    exchange.sendResponseHeaders(302, -1);
    exchange.close();
  }

  private void accessToken(HttpExchange exchange) throws IOException {
    Map<String, String> body = form(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
    String challenge = challenges.remove(body.get("code"));
    boolean ok = secretKey.equals(exchange.getRequestHeaders().getFirst("secret_key"))
        && appId.equals(body.get("app_id")) && "authorization_code".equals(body.get("grant_type"))
        && challenge != null && body.get("code_verifier") != null && challenge.equals(s256(body.get("code_verifier")));
    if (!ok) {
      respond(exchange, 200, "{\"error\":-14003,\"error_name\":\"invalid\",\"error_reason\":\"invalid grant\"}");
      return;
    }
    String token = "zalo-access-" + UUID.randomUUID();
    tokens.put(token, nextUser);
    respond(exchange, 200, "{\"access_token\":\"" + token + "\",\"refresh_token\":\"zalo-refresh\",\"expires_in\":\"3600\"}");
  }

  private void me(HttpExchange exchange) throws IOException {
    String token = exchange.getRequestHeaders().getFirst("access_token");
    lastAccessToken = token == null ? "" : token;
    String user = token == null ? null : tokens.get(token);
    if (user == null) {
      respond(exchange, 200, "{\"error\":-216,\"message\":\"Access token is invalid\"}");
      return;
    }
    respond(exchange, 200, "{\"id\":\"" + user + "\",\"name\":\"Someone\"}");
  }

  private static String s256(String verifier) {
    try {
      return Base64.getUrlEncoder().withoutPadding()
          .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static Map<String, String> form(String raw) {
    Map<String, String> values = new HashMap<>();
    if (raw != null) {
      for (String pair : raw.split("&")) {
        int eq = pair.indexOf('=');
        if (eq > 0) {
          values.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
              URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
        }
      }
    }
    return values;
  }

  private static void respond(HttpExchange exchange, int status, String json) throws IOException {
    byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().add("Content-Type", "application/json");
    exchange.sendResponseHeaders(status, bytes.length);
    exchange.getResponseBody().write(bytes);
    exchange.close();
  }

  @Override
  public void close() {
    server.stop(0);
  }
}
