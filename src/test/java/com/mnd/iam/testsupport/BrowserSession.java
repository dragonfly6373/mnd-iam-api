package com.mnd.iam.testsupport;

import java.io.IOException;
import java.net.CookieManager;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

/** A browser stand-in for tests: cookies kept, redirects followed by hand, HTML accepted. */
public final class BrowserSession {

  private final HttpClient client = HttpClient.newBuilder()
      .cookieHandler(new CookieManager())
      .followRedirects(HttpClient.Redirect.NEVER)
      .build();

  public HttpResponse<String> get(String url) {
    try {
      return client.send(HttpRequest.newBuilder(URI.create(url)).header("Accept", "text/html").GET().build(),
          HttpResponse.BodyHandlers.ofString());
    } catch (IOException e) {
      throw new IllegalStateException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  /** The value of a cookie the browser holds for this URL, or null. */
  public String cookie(String url, String name) {
    return ((CookieManager) client.cookieHandler().orElseThrow()).getCookieStore().get(URI.create(url)).stream()
        .filter(cookie -> cookie.getName().equals(name)).map(java.net.HttpCookie::getValue).findFirst().orElse(null);
  }

  /** POST a form with this browser's cookies (the page's CSRF token must be part of the body). */
  public HttpResponse<String> submit(String url, String body) {
    try {
      return client.send(HttpRequest.newBuilder(URI.create(url)).header("Accept", "text/html")
          .header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(body)).build(),
          HttpResponse.BodyHandlers.ofString());
    } catch (IOException e) {
      throw new IllegalStateException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  /** The value of the hidden {@code _csrf} input of a rendered page. */
  public static String csrfToken(HttpResponse<String> page) {
    var matcher = java.util.regex.Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"").matcher(page.body());
    if (!matcher.find()) {
      throw new IllegalStateException("no CSRF token in the page");
    }
    return matcher.group(1);
  }

  /** POST a form (a back-channel call: no cookies are sent); extra headers as name, value pairs. */
  public static HttpResponse<String> postForm(String url, String body, String... headers) {
    try {
      HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url))
          .header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(body));
      for (int i = 0; i + 1 < headers.length; i += 2) {
        request.header(headers[i], headers[i + 1]);
      }
      return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
    } catch (IOException e) {
      throw new IllegalStateException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  /** The Location header of a redirect, resolved against the request URL. */
  public static String location(HttpResponse<?> response) {
    return response.request().uri().resolve(response.headers().firstValue("Location").orElseThrow()).toString();
  }

  /** A browser and the response of its last step (the upstream callback). */
  public record Result(BrowserSession browser, HttpResponse<String> callback) {}

  /** A back-channel GET (no cookies); extra headers as name, value pairs. */
  public static HttpResponse<String> getWith(String url, String... headers) {
    try {
      HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url)).GET();
      for (int i = 0; i + 1 < headers.length; i += 2) {
        request.header(headers[i], headers[i + 1]);
      }
      return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
    } catch (IOException e) {
      throw new IllegalStateException(e);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }
}
