package com.mnd.iam.domain.authentication.service;

import com.mnd.iam.domain.authentication.dto.ZaloLocation;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The real adapter on Zalo's Graph API (ADR-006 D3, D9; store-api ADR-049 D2, ADR-054 D4): {@code GET /v2.0/me?fields=id}
 * with the user's access token and an {@code appsecret_proof} (HMAC-SHA-256 of the token under the Mini App's secret
 * key), and {@code GET /v2.0/me/info} with the access token, the location token, and the secret key as headers. Zalo can
 * answer HTTP 200 with a non-zero {@code error}, so the body is checked. Connect 2 s, read 3 s, no retry. It logs nothing
 * itself (the callers do) and never puts a token or coordinate in a message. Needs credentials: host-only against Zalo.
 */
public final class GraphZaloAdapter implements ZaloIdentityVerifier, ZaloLocationResolver, ZaloPhoneResolver {

  static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(2);
  static final Duration READ_TIMEOUT = Duration.ofSeconds(3);

  private final HttpClient http;
  private final URI base;
  private final byte[] secretKey;
  private final String secretKeyText;
  private final JsonMapper json;

  public GraphZaloAdapter(String baseUrl, String secretKey, JsonMapper json) {
    this.http = HttpClient.newBuilder().connectTimeout(CONNECT_TIMEOUT).followRedirects(HttpClient.Redirect.NEVER).build();
    this.base = URI.create(baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl);
    this.secretKeyText = secretKey;
    this.secretKey = secretKey.getBytes(StandardCharsets.UTF_8);
    this.json = json;
  }

  @Override
  public String verify(String accessToken) {
    JsonNode body = get("/v2.0/me?fields=" + URLEncoder.encode("id", StandardCharsets.UTF_8), java.util.Map.of(
        "access_token", accessToken, "appsecret_proof", proof(accessToken)));
    if (body.path("error").asInt(0) != 0) {
      throw new ZaloException(ZaloException.Kind.REFUSED, "Zalo refused the access token");
    }
    String id = body.path("id").asString("");
    if (id.isBlank()) {
      throw new ZaloException(ZaloException.Kind.UNAVAILABLE, "Zalo answered without a user id");
    }
    return id;
  }

  @Override
  public String resolvePhone(String accessToken, String phoneToken) {
    JsonNode body = get("/v2.0/me/info", java.util.Map.of("access_token", accessToken, "code", phoneToken,
        "secret_key", secretKeyText));
    if (body.path("error").asInt(0) != 0) {
      throw new ZaloException(ZaloException.Kind.REFUSED, "Zalo refused the phone token");
    }
    String number = body.path("data").path("number").asString("");
    if (number.isBlank()) {
      throw new ZaloException(ZaloException.Kind.REFUSED, "Zalo returned no phone number");
    }
    return number;
  }

  @Override
  public ZaloLocation resolve(String accessToken, String locationToken) {
    JsonNode body = get("/v2.0/me/info", java.util.Map.of("access_token", accessToken, "code", locationToken,
        "secret_key", secretKeyText));
    if (body.path("error").asInt(0) != 0) {
      throw new ZaloException(ZaloException.Kind.REFUSED, "Zalo refused the location token");
    }
    JsonNode data = body.path("data");
    try {
      BigDecimal lat = new BigDecimal(data.path("latitude").asString(""));
      BigDecimal lng = new BigDecimal(data.path("longitude").asString(""));
      if (lat.abs().compareTo(BigDecimal.valueOf(90)) > 0 || lng.abs().compareTo(BigDecimal.valueOf(180)) > 0) {
        throw new ZaloException(ZaloException.Kind.REFUSED, "Zalo returned coordinates out of range");
      }
      return new ZaloLocation(lat, lng);
    } catch (NumberFormatException e) {
      throw new ZaloException(ZaloException.Kind.REFUSED, "Zalo returned no usable coordinates");
    }
  }

  private JsonNode get(String pathAndQuery, java.util.Map<String, String> headers) {
    HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + pathAndQuery)).timeout(READ_TIMEOUT).GET();
    headers.forEach(request::header);
    try {
      HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
      int status = response.statusCode();
      if (status >= 500) {
        throw new ZaloException(ZaloException.Kind.UNAVAILABLE, "Zalo answered " + status);
      }
      if (status == 401 || status == 403 || status == 400) {
        throw new ZaloException(ZaloException.Kind.REFUSED, "Zalo answered " + status);
      }
      if (status != 200) {
        throw new ZaloException(ZaloException.Kind.UNAVAILABLE, "Zalo answered " + status);
      }
      return json.readTree(response.body());
    } catch (IOException e) {
      throw new ZaloException(ZaloException.Kind.UNAVAILABLE, "Zalo could not be reached or answered unreadably", e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new ZaloException(ZaloException.Kind.UNAVAILABLE, "interrupted while calling Zalo", e);
    } catch (tools.jackson.core.JacksonException e) {
      throw new ZaloException(ZaloException.Kind.UNAVAILABLE, "Zalo answered unreadably");
    }
  }

  private String proof(String accessToken) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(secretKey, "HmacSHA256"));
      return HexFormat.of().formatHex(mac.doFinal(accessToken.getBytes(StandardCharsets.UTF_8)));
    } catch (java.security.GeneralSecurityException e) {
      throw new IllegalStateException("HmacSHA256 is unavailable", e);
    }
  }
}
