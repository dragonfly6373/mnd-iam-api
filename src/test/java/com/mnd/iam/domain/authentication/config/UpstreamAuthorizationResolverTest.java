package com.mnd.iam.domain.authentication.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

/** Rehearsal 4.1: a registration configured through Spring Boot properties keeps the sign-in filter's callback path. */
class UpstreamAuthorizationResolverTest {

  @Test
  void aGoogleRegistrationWithBootsDefaultRedirectUriReturnsToTheLoginCallback() {
    // Boot's property mapper builds Google from CommonOAuth2Provider and leaves its default redirect-uri template.
    var google = CommonOAuth2Provider.GOOGLE.getBuilder("google").clientId("id").clientSecret("secret").build();
    OAuth2AuthorizationRequestResolver resolver = new UpstreamAdapters(new UpstreamAdapterSettings(new UpstreamAdapterSettings.Apple("", "", "", "", ""),
        new UpstreamAdapterSettings.ZaloWeb("", "", "", "")), null,
        Clock.systemUTC()).authorizationResolver(new InMemoryClientRegistrationRepository(google));
    MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oauth2/authorization/google");
    request.setScheme("https");
    request.setServerName("iam.market.vn");
    request.setServerPort(443);

    OAuth2AuthorizationRequest authorization = resolver.resolve(request);

    assertThat(authorization).isNotNull();
    assertThat(authorization.getRedirectUri()).isEqualTo("https://iam.market.vn/login/oauth2/code/google");
  }
}
