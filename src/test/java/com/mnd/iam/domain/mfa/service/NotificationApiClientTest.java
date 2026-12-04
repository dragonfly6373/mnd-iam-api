package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * ADR-009: the notification client and its two adapters against an in-process stub of mnd-notification-api (loopback
 * only; no real call). Every value below that looks like a key, code, phone or email is fake.
 */
@Tag("mfa")
class NotificationApiClientTest {

  private static final String KEY = "fake-notification-api-key-do-not-use";
  private static final String CODE = "483920";
  private static final String PHONE = "+84901234567";
  private static final String EMAIL = "person@example.test";
  private static final String IDENTITY = "11111111-2222-3333-4444-555555555555";

  @RegisterExtension final LogCapture logs = new LogCapture();

  private HttpServer server;
  private final List<String> bodies = Collections.synchronizedList(new ArrayList<>());
  private final List<String> authorizations = Collections.synchronizedList(new ArrayList<>());
  private final AtomicInteger calls = new AtomicInteger();
  private volatile int status = 202;
  private volatile String response = "{\"data\":{\"id\":\"msg-1\",\"status\":\"pending\",\"deduplicated\":false}}";
  private volatile long delayMillis = 0;
  private volatile int failuresBeforeSuccess = 0;

  @BeforeEach
  void start() throws Exception {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/messages", exchange -> {
      int call = calls.incrementAndGet();
      bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
      authorizations.add(exchange.getRequestHeaders().getFirst("Authorization"));
      if (delayMillis > 0) {
        try {
          Thread.sleep(delayMillis);
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
        }
      }
      int code = call <= failuresBeforeSuccess ? 503 : status;
      byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
      try {
        exchange.sendResponseHeaders(code, bytes.length);
        exchange.getResponseBody().write(bytes);
      } catch (IOException clientGone) {
        // the caller timed out and left
      }
      exchange.close();
    });
    server.start();
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  private String baseUrl() {
    return "http://127.0.0.1:" + server.getAddress().getPort();
  }

  private NotificationPhoneOtpDelivery phone(Duration total) {
    return new NotificationPhoneOtpDelivery(new NotificationApiClient(baseUrl(), KEY, Duration.ofSeconds(1), total));
  }

  private NotificationEmailDelivery email(Duration total) {
    return new NotificationEmailDelivery(new NotificationApiClient(baseUrl(), KEY, Duration.ofSeconds(1), total), 10);
  }

  private String sendPhone(Duration total) throws Exception {
    return phone(total).send(PHONE, CODE, "challenge-1", IDENTITY, null);
  }

  @Test
  void anAcceptedPhoneCodeIsOneAuthenticatedPostWithTheContractedBodyAndReturnsTheMessageId() throws Exception {
    assertThat(sendPhone(Duration.ofSeconds(4))).isEqualTo("msg-1");

    assertThat(calls.get()).isEqualTo(1);
    assertThat(authorizations).containsExactly("Bearer " + KEY);
    JsonNode body = JsonMapper.builder().build().readTree(bodies.get(0));
    assertThat(body.path("idempotencyKey").asString()).isEqualTo("otp:challenge-1");
    assertThat(body.path("template").asString()).isEqualTo("otp.phone");
    assertThat(body.path("locale").asString()).isEqualTo("vi");
    assertThat(body.path("recipient").path("ref").asString()).isEqualTo(IDENTITY);
    assertThat(body.path("recipient").path("phone").asString()).isEqualTo(PHONE);
    assertThat(body.path("recipient").has("email")).isFalse();
    assertThat(body.path("data").path("code").asString()).isEqualTo(CODE);
    assertThat(body.path("data").path("ttlMinutes").asString()).isEqualTo("5");
    assertThat(body.path("data").size()).isEqualTo(2);
    assertThat(body.path("resource").path("type").asString()).isEqualTo("otp_challenge");
    assertThat(body.path("resource").path("id").asString()).isEqualTo("challenge-1");
    logs.assertLogged(Severity.INFO, NotificationApiClient.class.getName(), "mfa.notification.accepted template=otp.phone");
    logs.assertNotContains(KEY, CODE, PHONE, EMAIL);
  }

  @Test
  void aVerifiedEmailIsPassedForTheFallbackOnlyWhenTheCallerGivesIt() throws Exception {
    phone(Duration.ofSeconds(4)).send(PHONE, CODE, "challenge-2", IDENTITY, EMAIL);
    assertThat(JsonMapper.builder().build().readTree(bodies.get(0)).path("recipient").path("email").asString())
        .isEqualTo(EMAIL);
    logs.assertNotContains(EMAIL, PHONE, CODE);
  }

  @Test
  void anEmailCodeUsesTheEmailTemplateAndItsOwnKey() throws Exception {
    email(Duration.ofSeconds(4)).send(EMAIL, CODE, "verification-9", IDENTITY);

    JsonNode body = JsonMapper.builder().build().readTree(bodies.get(0));
    assertThat(body.path("idempotencyKey").asString()).isEqualTo("otp-email:verification-9");
    assertThat(body.path("template").asString()).isEqualTo("otp.email");
    assertThat(body.path("recipient").path("email").asString()).isEqualTo(EMAIL);
    assertThat(body.path("recipient").has("phone")).isFalse();
    assertThat(body.path("data").path("ttlMinutes").asString()).isEqualTo("10");
    assertThat(body.path("resource").path("type").asString()).isEqualTo("email_verification");
    logs.assertNotContains(KEY, CODE, PHONE, EMAIL);
  }

  @Test
  void aReplayAnsweredWithDeduplicatedTrueCountsAsSent() throws Exception {
    response = "{\"data\":{\"id\":\"msg-first\",\"status\":\"success\",\"deduplicated\":true}}";
    assertThat(sendPhone(Duration.ofSeconds(4))).isEqualTo("msg-first");
    logs.assertLogged(Severity.INFO, NotificationApiClient.class.getName(),
        "mfa.notification.accepted template=otp.phone resource=challenge-1 attempts=1 deduplicated=true");
  }

  @Test
  void permanentRefusalsFailAtOnceWithoutARetryAndLogAtTheirLevel() {
    for (int refused : new int[] {400, 409, 413}) {
      calls.set(0);
      status = refused;
      response = refused == 400
          ? "{\"errors\":[{\"code\":\"VALIDATION_ERROR\",\"message\":\"bad\",\"field\":\"recipient.phone\"}]}" : "{}";
      assertThatThrownBy(() -> sendPhone(Duration.ofSeconds(4))).isInstanceOf(OtpDeliveryUnavailableException.class)
          .hasMessageContaining(Integer.toString(refused)).hasMessageNotContaining(CODE).hasMessageNotContaining(PHONE);
      assertThat(calls.get()).as("status " + refused).isEqualTo(1);
    }
    logs.assertLogged(Severity.ERROR, NotificationApiClient.class.getName(),
        "mfa.notification.rejected template=otp.phone resource=challenge-1 status=400 field=recipient.phone");
    logs.assertLogged(Severity.ERROR, NotificationApiClient.class.getName(), "mfa.notification.rejected template=otp.phone resource=challenge-1 status=409");
    logs.assertLogged(Severity.ERROR, NotificationApiClient.class.getName(), "mfa.notification.rejected template=otp.phone resource=challenge-1 status=413");
    logs.assertNotContains(KEY, CODE, PHONE, EMAIL);
  }

  @Test
  void aRefusedKeyIsAnAlertAndDoesNotRetry() {
    for (int refused : new int[] {401, 403}) {
      calls.set(0);
      status = refused;
      response = "{}";
      assertThatThrownBy(() -> sendPhone(Duration.ofSeconds(4))).isInstanceOf(OtpDeliveryUnavailableException.class);
      assertThat(calls.get()).isEqualTo(1);
    }
    logs.assertLogged(Severity.ALERT, NotificationApiClient.class.getName(),
        "mfa.notification.credentialRefused template=otp.phone resource=challenge-1 status=401");
    logs.assertLogged(Severity.ALERT, NotificationApiClient.class.getName(),
        "mfa.notification.credentialRefused template=otp.phone resource=challenge-1 status=403");
    logs.assertNotContains(KEY, CODE, PHONE);
  }

  @Test
  void aRateLimitIsAWarningAndDoesNotWait() {
    status = 429;
    response = "{}";
    long started = System.nanoTime();
    assertThatThrownBy(() -> sendPhone(Duration.ofSeconds(4))).isInstanceOf(OtpDeliveryUnavailableException.class);
    assertThat(calls.get()).isEqualTo(1);
    assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(2));
    logs.assertLogged(Severity.WARNING, NotificationApiClient.class.getName(), "mfa.notification.rateLimited template=otp.phone");
  }

  @Test
  void aServerErrorIsRetriedWithTheSameKeyAndBodyAndThenSucceeds() throws Exception {
    failuresBeforeSuccess = 2;

    assertThat(sendPhone(Duration.ofSeconds(4))).isEqualTo("msg-1");

    assertThat(calls.get()).isEqualTo(3);
    assertThat(bodies).hasSize(3).containsOnly(bodies.get(0));
    assertThat(JsonMapper.builder().build().readTree(bodies.get(2)).path("idempotencyKey").asString())
        .isEqualTo("otp:challenge-1");
    logs.assertLogged(Severity.INFO, NotificationApiClient.class.getName(),
        "mfa.notification.accepted template=otp.phone resource=challenge-1 attempts=3");
  }

  @Test
  void aServiceThatStaysDownFailsInsideTheBoundAfterRetryingTheSameKey() {
    failuresBeforeSuccess = Integer.MAX_VALUE;
    long started = System.nanoTime();

    assertThatThrownBy(() -> sendPhone(Duration.ofMillis(700))).isInstanceOf(OtpDeliveryUnavailableException.class);

    assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(3));
    assertThat(calls.get()).isGreaterThanOrEqualTo(2);
    assertThat(bodies).containsOnly(bodies.get(0));
    logs.assertLogged(Severity.WARNING, NotificationApiClient.class.getName(),
        "mfa.notification.unavailable template=otp.phone resource=challenge-1");
    logs.assertNotContains(KEY, CODE, PHONE);
  }

  @Test
  void aServiceThatAnswersTooSlowlyFailsAtTheBound() {
    delayMillis = 3000;
    long started = System.nanoTime();

    assertThatThrownBy(() -> sendPhone(Duration.ofMillis(600))).isInstanceOf(OtpDeliveryUnavailableException.class);

    assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(2));
  }

  @Test
  void aRefusedConnectionFailsInsideTheBound() {
    int port = server.getAddress().getPort();
    server.stop(0);
    NotificationPhoneOtpDelivery down = new NotificationPhoneOtpDelivery(
        new NotificationApiClient("http://127.0.0.1:" + port, KEY, Duration.ofSeconds(1), Duration.ofMillis(600)));
    long started = System.nanoTime();

    assertThatThrownBy(() -> down.send(PHONE, CODE, "challenge-1", IDENTITY, null))
        .isInstanceOf(OtpDeliveryUnavailableException.class).hasMessageNotContaining(KEY);

    assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(3));
    logs.assertNotContains(KEY, CODE, PHONE);
  }

  @Test
  void theThreeArgumentSendOfTheNotificationAdaptersRefusesWithoutAnIdentity() {
    assertThatThrownBy(() -> phone(Duration.ofSeconds(1)).send(PHONE, CODE, "c")).isInstanceOf(OtpDeliveryUnavailableException.class);
    assertThat(calls.get()).isZero();
  }

  @Test
  void theSwitchIsOffByDefaultAndBuildsNothing() {
    runner().run(context -> {
      assertThat(context).doesNotHaveBean(NotificationApiClient.class);
      assertThat(context).doesNotHaveBean(PhoneOtpDelivery.class);
      assertThat(context).doesNotHaveBean(EmailDelivery.class);
    });
    runner()
        .withPropertyValues("iam.notification.client.enabled=false", "iam.notification.client.api-key=" + KEY)
        .run(context -> assertThat(context).doesNotHaveBean(PhoneOtpDelivery.class));
  }

  @Test
  void theSwitchOnBuildsBothAdaptersUnderTheNotificationName() {
    runner()
        .withPropertyValues("iam.notification.client.enabled=true", "iam.notification.client.base-url=" + baseUrl(),
            "iam.notification.client.api-key=" + KEY)
        .run(context -> {
          assertThat(context.getBean(PhoneOtpDelivery.class).adapter()).isEqualTo("notification_api");
          assertThat(context.getBean(PhoneOtpDelivery.class).channel()).isEqualTo("ZALO_ZNS");
          assertThat(context.getBean(EmailDelivery.class).adapter()).isEqualTo("notification_api");
        });
    logs.assertNotContains(KEY);
  }

  @Test
  void theSwitchOnWithoutUrlOrKeyStopsStartupNamingTheVariable() {
    runner()
        .withPropertyValues("iam.notification.client.enabled=true", "iam.notification.client.api-key=" + KEY)
        .run(context -> assertThat(context).hasFailed().getFailure().rootCause()
            .hasMessageContaining("IAM_NOTIFICATION_API_URL"));
    runner()
        .withPropertyValues("iam.notification.client.enabled=true", "iam.notification.client.base-url=" + baseUrl())
        .run(context -> assertThat(context).hasFailed().getFailure().rootCause()
            .hasMessageContaining("IAM_NOTIFICATION_API_KEY"));
    logs.assertLogged(Severity.ERROR, NotificationClientConfiguration.class.getName(), "config.startup.failed");
    logs.assertNotContains(KEY);
  }

  @Test
  void theSwitchOnRefusesToStartWhileTheLegacySmtpHostIsConfiguredNamingTheSettingNotTheValue() {
    runner()
        .withPropertyValues("iam.notification.client.enabled=true", "iam.notification.client.base-url=" + baseUrl(),
            "iam.notification.client.api-key=" + KEY, "iam.smtp.host=smtp.secret-host.example")
        .run(context -> assertThat(context).hasFailed().getFailure().rootCause()
            .hasMessageContaining("IAM_SMTP_HOST").hasMessageNotContaining("secret-host"));
    logs.assertLogged(Severity.CRITICAL, NotificationClientConfiguration.class.getName(),
        "config.startup.failed reason=legacySmtpConfigured setting=iam.smtp.host");
    logs.assertNotContains("secret-host", KEY);
  }

  @Test
  void theSwitchOnStartsWithoutSmtpHostEvenWhenOtherSmtpSettingsAreLeftOver() {
    runner()
        .withPropertyValues("iam.notification.client.enabled=true", "iam.notification.client.base-url=" + baseUrl(),
            "iam.notification.client.api-key=" + KEY, "iam.smtp.host=", "iam.smtp.port=2525", "iam.smtp.username=u")
        .run(context -> assertThat(context).hasNotFailed());
  }

  @Test
  void theSwitchOffIgnoresTheSmtpHostAsBefore() {
    runner().withPropertyValues("iam.smtp.host=smtp.example.test").run(context -> {
      assertThat(context).hasNotFailed();
      assertThat(context).doesNotHaveBean(NotificationClientConfiguration.NotificationClientStartupGuard.class);
    });
  }

  @Test
  void withTheSwitchOffTheOldAdaptersKeepTheirBehaviourThroughTheNewDefaultMethods() throws Exception {
    DevOtpSink sink = new DevOtpSink(new org.springframework.mock.env.MockEnvironment());
    assertThat(sink.send(PHONE, CODE, "c-1", IDENTITY, EMAIL)).isEqualTo("dev-c-1");
    assertThat(sink.lastCode(PHONE)).isEqualTo(CODE);
    assertThat(calls.get()).isZero();
  }

  /** A plain context has no Duration conversion; the application's own context does. */
  private static ApplicationContextRunner runner() {
    return new ApplicationContextRunner().withUserConfiguration(NotificationClientConfiguration.class)
        .withInitializer(context -> context.getBeanFactory().setConversionService(
            org.springframework.boot.convert.ApplicationConversionService.getSharedInstance()));
  }
}
