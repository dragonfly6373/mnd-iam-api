package com.mnd.iam.common.config.proxy;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;

/** Sends token requests with a spoofed {@code X-Forwarded-For}, one distinct value per request. */
final class ProxyTrustSupport {

  private ProxyTrustSupport() {}

  /** Status codes of {@code count} POSTs to the token endpoint, each claiming a different client address. */
  static List<Integer> tokenPosts(int port, int count) throws Exception {
    HttpClient client = HttpClient.newHttpClient();
    List<Integer> statuses = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      statuses.add(client.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/token"))
          .header("Content-Type", "application/x-www-form-urlencoded")
          .header("X-Forwarded-For", "198.51." + java.util.concurrent.ThreadLocalRandom.current().nextInt(1, 255) + "." + (i + 1))
          .POST(HttpRequest.BodyPublishers.ofString("grant_type=client_credentials")).build(),
          HttpResponse.BodyHandlers.ofString()).statusCode());
    }
    return statuses;
  }
}
