package com.mnd.iam.domain.sso.config;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;

/**
 * Extension point of the REST-API chain (chain 3, E03-T08). A bean of this type may add a filter to the chain, for
 * example the API-key authentication of E05-T01 (store-api SAD §13: API keys are a second credential type on the
 * same routes). It runs before the chain is built; the route rules stay in {@link RestApiSecurityConfiguration}.
 */
@FunctionalInterface
public interface RestApiChainCustomizer {

  void customize(HttpSecurity http) throws Exception;
}
