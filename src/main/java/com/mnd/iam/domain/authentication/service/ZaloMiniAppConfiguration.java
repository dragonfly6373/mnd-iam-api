package com.mnd.iam.domain.authentication.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import tools.jackson.databind.json.JsonMapper;

/**
 * Chooses the Zalo adapter (ADR-006 D3). Off unless {@code iam.zalo-mini-app.enabled=true}. Then: the dev adapter when
 * {@code iam.zalo-mini-app.dev-stub.enabled=true} (refused with {@code prod}), else the Graph adapter when
 * {@code iam.zalo-mini-app.secret-key} ({@code IAM_ZALO_MINI_APP_SECRET_KEY}) is set (with {@code prod} the Graph base
 * URL must be https), else none: the sign-in answers {@code temporarily_unavailable}. Never logs the key.
 */
@Configuration(proxyBeanMethods = false)
class ZaloMiniAppConfiguration {

  private static final Logger log = LoggerFactory.getLogger(ZaloMiniAppConfiguration.class);

  @Bean
  ZaloAdapters zaloAdapters(Environment env, JsonMapper json) {
    if (!env.getProperty("iam.zalo-mini-app.enabled", Boolean.class, false)) {
      return ZaloAdapters.NONE;
    }
    boolean prod = env.acceptsProfiles(Profiles.of("prod"));
    if (env.getProperty("iam.zalo-mini-app.dev-stub.enabled", Boolean.class, false)) {
      if (prod) {
        log.error("zalo.startup.failed reason=devStubWithProd action=disableIamZaloMiniAppDevStub");
        throw new IllegalStateException("iam.zalo-mini-app.dev-stub.enabled is refused with the prod profile");
      }
      log.warn("zalo.devStub.enabled");
      DevZaloAdapter dev = new DevZaloAdapter();
      return new ZaloAdapters(dev, dev, dev);
    }
    String secretKey = env.getProperty("iam.zalo-mini-app.secret-key", "");
    if (secretKey.isBlank()) {
      log.warn("zalo.adapter.missing reason=noSecretKey action=setIamZaloMiniAppSecretKey");
      return ZaloAdapters.NONE;
    }
    String base = env.getProperty("iam.zalo-mini-app.graph-base-url", "https://graph.zalo.me");
    if (prod && !base.startsWith("https://")) {
      log.error("zalo.startup.failed reason=graphBaseUrlNotHttps");
      throw new IllegalStateException("iam.zalo-mini-app.graph-base-url must be https with the prod profile");
    }
    GraphZaloAdapter graph = new GraphZaloAdapter(base, secretKey, json);
    return new ZaloAdapters(graph, graph, graph);
  }

  /** The three ports, possibly absent. */
  record ZaloAdapters(ZaloIdentityVerifier verifier, ZaloLocationResolver location, ZaloPhoneResolver phone) {
    static final ZaloAdapters NONE = new ZaloAdapters(null, null, null);
  }
}
