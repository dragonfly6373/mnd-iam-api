package com.mnd.iam.testsupport;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A minimal upstream OpenID Connect provider for sign-in tests (E03-T03, ADR-002's "stubbed
 * upstream"): discovery, JWKS, an authorization endpoint that signs the person in without a page,
 * and a token endpoint that returns an RS256 ID token for the subject chosen with {@link #nextSubject}.
 * Test-only; it checks nothing about the client beyond the authorization code.
 */
public final class StubOidcProvider implements AutoCloseable {

  private final HttpServer server;
  private final RSAKey key;
  private final String clientId;
  private final Map<String, Pending> codes = new ConcurrentHashMap<>();
  private volatile String nextSubject = "stub-subject";
  private volatile String nextEmail;
  private volatile boolean nextEmailVerified;
  private volatile String nextGivenName;
  private volatile String nextFamilyName;
  private volatile String idTokenIssued;
  private volatile Map<String, String> lastTokenRequest = Map.of();

  private record Pending(String subject, String nonce, String email, boolean emailVerified, String givenName,
      String familyName) {}

  public StubOidcProvider(String clientId) throws IOException, JOSEException {
    this.clientId = clientId;
    this.key = new RSAKeyGenerator(2048).keyID("stub-key").generate();
    this.server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/.well-known/openid-configuration", this::discovery);
    server.createContext("/jwks", exchange -> respond(exchange, 200, new JWKSet(key.toPublicJWK()).toString()));
    server.createContext("/authorize", this::authorize);
    server.createContext("/token", this::token);
    // Apple's endpoint paths (E03-T12): the same handlers.
    server.createContext("/auth/keys", exchange -> respond(exchange, 200, new JWKSet(key.toPublicJWK()).toString()));
    server.createContext("/auth/authorize", this::authorize);
    server.createContext("/auth/token", this::token);
    server.start();
  }

  public String issuer() {
    return "http://127.0.0.1:" + server.getAddress().getPort();
  }

  /** The subject the next completed sign-in at this upstream will carry. */
  public void nextSubject(String subject) {
    this.nextSubject = subject;
  }

  /** The email claims of the next completed sign-ins ({@code null} email: none); stays until changed. */
  public void nextEmail(String email, boolean verified, String givenName, String familyName) {
    this.nextEmail = email;
    this.nextEmailVerified = verified;
    this.nextGivenName = givenName;
    this.nextFamilyName = familyName;
  }

  /** The form fields of the last token request (to inspect the client secret an adapter sent). */
  public Map<String, String> lastTokenRequest() {
    return lastTokenRequest;
  }

  /** The last ID token this stub issued (so a test can assert it was never stored). */
  public String lastIdToken() {
    return idTokenIssued;
  }

  private void discovery(HttpExchange exchange) throws IOException {
    String issuer = issuer();
    respond(exchange, 200, "{\"issuer\":\"" + issuer + "\",\"authorization_endpoint\":\"" + issuer
        + "/authorize\",\"token_endpoint\":\"" + issuer + "/token\",\"jwks_uri\":\"" + issuer
        + "/jwks\",\"response_types_supported\":[\"code\"],\"subject_types_supported\":[\"public\"],"
        + "\"id_token_signing_alg_values_supported\":[\"RS256\"],"
        + "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\",\"client_secret_post\"]}");
  }

  private void authorize(HttpExchange exchange) throws IOException {
    Map<String, String> query = form(exchange.getRequestURI().getRawQuery());
    String code = UUID.randomUUID().toString();
    codes.put(code, new Pending(nextSubject, query.get("nonce"), nextEmail, nextEmailVerified, nextGivenName, nextFamilyName));
    String location = query.get("redirect_uri") + "?code=" + code + "&state="
        + java.net.URLEncoder.encode(query.get("state"), StandardCharsets.UTF_8);
    exchange.getResponseHeaders().add("Location", location);
    exchange.sendResponseHeaders(302, -1);
    exchange.close();
  }

  private void token(HttpExchange exchange) throws IOException {
    Map<String, String> body = form(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
    lastTokenRequest = body;
    Pending pending = codes.remove(body.get("code"));
    if (pending == null) {
      respond(exchange, 400, "{\"error\":\"invalid_grant\"}");
      return;
    }
    try {
      JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
          .issuer(issuer()).subject(pending.subject()).audience(clientId)
          .issueTime(new Date()).expirationTime(new Date(System.currentTimeMillis() + 300_000));
      if (pending.nonce() != null) {
        claims.claim("nonce", pending.nonce());
      }
      if (pending.email() != null) {
        claims.claim("email", pending.email()).claim("email_verified", pending.emailVerified());
        if (pending.givenName() != null) {
          claims.claim("given_name", pending.givenName());
        }
        if (pending.familyName() != null) {
          claims.claim("family_name", pending.familyName());
        }
      }
      SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
          claims.build());
      jwt.sign(new RSASSASigner(key));
      idTokenIssued = jwt.serialize();
      Map<String, Object> response = new HashMap<>();
      response.put("access_token", "stub-access-" + UUID.randomUUID());
      response.put("token_type", "Bearer");
      response.put("expires_in", 300);
      response.put("id_token", idTokenIssued);
      respond(exchange, 200, new com.nimbusds.jose.shaded.gson.Gson().toJson(response));
    } catch (JOSEException e) {
      throw new IOException(e);
    }
  }

  private static Map<String, String> form(String raw) {
    Map<String, String> values = new HashMap<>();
    if (raw == null) {
      return values;
    }
    for (String pair : raw.split("&")) {
      int eq = pair.indexOf('=');
      if (eq > 0) {
        values.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
            URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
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
