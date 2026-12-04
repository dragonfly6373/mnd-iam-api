package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.common.logging.SeverityMarkers;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The one HTTP call IAM makes to mnd-notification-api: {@code POST /messages} (ADR-009). The API key, the code, the phone
 * number and the email address never reach a log line or an exception message. Retries use the same key and body and only
 * run inside {@code totalTimeout} while the person waits (connection failure, timeout, or {@code 5xx}); every other
 * refusal fails now. The code is never stored here.
 */
final class NotificationApiClient {

  private static final Logger log = LoggerFactory.getLogger(NotificationApiClient.class);
  private static final long RETRY_PAUSE_MILLIS = 150;

  private final HttpClient http;
  private final URI messagesUri;
  private final String authorization;
  private final Duration totalTimeout;
  private final JsonMapper json = JsonMapper.builder().build();

  NotificationApiClient(String baseUrl, String apiKey, Duration connectTimeout, Duration totalTimeout) {
    String base = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
    this.messagesUri = URI.create(base + "/messages");
    this.authorization = "Bearer " + apiKey;
    this.totalTimeout = totalTimeout;
    this.http = HttpClient.newBuilder().connectTimeout(connectTimeout).followRedirects(HttpClient.Redirect.NEVER).build();
  }

  /** One message to send. {@code toString} shows no contact and no code. */
  record Message(String idempotencyKey, String template, String ref, String phone, String email, String code,
      String ttlMinutes, String resourceType, String resourceId) {
    @Override
    public String toString() {
      return "Message[template=" + template + ", resourceId=" + resourceId + "]";
    }
  }

  /** @return the service's message id ({@code data.id}) of the accepted message */
  String send(Message message) throws OtpDeliveryUnavailableException {
    byte[] body = body(message);
    long deadline = System.nanoTime() + totalTimeout.toNanos();
    int attempt = 0;
    String lastReason = "unknown";
    while (true) {
      attempt++;
      long remaining = deadline - System.nanoTime();
      if (remaining <= 0) {
        break;
      }
      HttpRequest request = HttpRequest.newBuilder(messagesUri).timeout(Duration.ofNanos(remaining))
          .header("Authorization", authorization).header("Content-Type", "application/json")
          .header("Accept", "application/json").POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
      try {
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        int status = response.statusCode();
        if (status == 202) {
          return accepted(message, response.body(), attempt);
        }
        if (status >= 500) {
          lastReason = "status" + status;
        } else {
          throw refused(message, status, response.body());
        }
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
        throw new OtpDeliveryUnavailableException("notification call interrupted", interrupted);
      } catch (IOException failure) {
        lastReason = failure.getClass().getSimpleName();
      }
      log.debug("mfa.notification.retry template={} resource={} attempt={} reason={}", message.template(),
          message.resourceId(), attempt, lastReason);
      try {
        Thread.sleep(RETRY_PAUSE_MILLIS);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
        throw new OtpDeliveryUnavailableException("notification call interrupted", interrupted);
      }
    }
    log.warn("mfa.notification.unavailable template={} resource={} attempts={} reason={}", message.template(),
        message.resourceId(), attempt - 1, lastReason);
    throw new OtpDeliveryUnavailableException("notification service did not accept the message in time");
  }

  private String accepted(Message message, String responseBody, int attempts) {
    String id = null;
    boolean deduplicated = false;
    try {
      JsonNode data = json.readTree(responseBody).path("data");
      if (data.path("id").isString()) {
        id = data.path("id").asString();
      }
      deduplicated = data.path("deduplicated").asBoolean(false);
    } catch (RuntimeException ignored) {
      // A body we cannot read still means 202: the service owns the message.
    }
    log.info("mfa.notification.accepted template={} resource={} attempts={} deduplicated={}", message.template(),
        message.resourceId(), attempts, deduplicated);
    return id;
  }

  private OtpDeliveryUnavailableException refused(Message message, int status, String responseBody) {
    if (status == 401 || status == 403) {
      log.error(SeverityMarkers.ALERT, "mfa.notification.credentialRefused template={} resource={} status={} "
          + "action=checkIamNotificationApiKey", message.template(), message.resourceId(), status);
    } else if (status == 429) {
      log.warn("mfa.notification.rateLimited template={} resource={} status=429", message.template(),
          message.resourceId());
    } else {
      log.error("mfa.notification.rejected template={} resource={} status={}{}", message.template(), message.resourceId(),
          status, status == 400 ? fieldOf(responseBody) : "");
    }
    return new OtpDeliveryUnavailableException("notification service refused the message: status " + status);
  }

  /** The {@code field} of the first error of a 400, only when it looks like a plain property name. */
  private String fieldOf(String responseBody) {
    try {
      String field = json.readTree(responseBody).path("errors").path(0).path("field").asString("");
      return field.matches("[A-Za-z0-9_.\\[\\]]{1,60}") ? " field=" + field : "";
    } catch (RuntimeException e) {
      return "";
    }
  }

  private byte[] body(Message message) {
    Map<String, Object> recipient = new LinkedHashMap<>();
    recipient.put("ref", message.ref());
    if (message.phone() != null) {
      recipient.put("phone", message.phone());
    }
    if (message.email() != null) {
      recipient.put("email", message.email());
    }
    Map<String, Object> root = new LinkedHashMap<>();
    root.put("idempotencyKey", message.idempotencyKey());
    root.put("template", message.template());
    root.put("locale", "vi");
    root.put("recipient", recipient);
    root.put("data", Map.of("code", message.code(), "ttlMinutes", message.ttlMinutes()));
    root.put("resource", Map.of("type", message.resourceType(), "id", message.resourceId()));
    return json.writeValueAsBytes(root);
  }
}
