package com.mnd.iam.domain.authentication.config;

import com.mnd.iam.domain.authentication.service.FederatedSignInService;
import com.mnd.iam.domain.authentication.service.SignInRefusedException;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;

/**
 * Where an upstream sign-in becomes an identity of this service (E03-T03). OIDC providers use the
 * verified ID token's subject and issuer, with no UserInfo call. Plain OAuth2 providers (Facebook)
 * fetch the user once and use the configured user-name attribute as the subject. Either way the
 * returned principal is {@link com.mnd.iam.domain.authentication.dto.SignedInIdentity}: no upstream
 * attribute or token reaches the session.
 */
@Configuration(proxyBeanMethods = false)
class FederatedUserConfiguration {

  @Bean
  OAuth2UserService<OidcUserRequest, OidcUser> federatedOidcUserService(FederatedSignInService signIn) {
    return request -> {
      String registration = request.getClientRegistration().getRegistrationId();
      var idToken = request.getIdToken();
      String issuer = idToken.getIssuer() == null ? null : idToken.getIssuer().toString();
      return signInOrFail(signIn, registration, idToken.getSubject(), issuer);
    };
  }

  @Bean
  OAuth2UserService<OAuth2UserRequest, OAuth2User> federatedOAuth2UserService(FederatedSignInService signIn) {
    DefaultOAuth2UserService fetch = new DefaultOAuth2UserService();
    return request -> {
      OAuth2User upstream = fetch.loadUser(request);
      String registration = request.getClientRegistration().getRegistrationId();
      return signInOrFail(signIn, registration, upstream.getName(), request.getClientRegistration()
          .getProviderDetails().getIssuerUri());
    };
  }

  private static com.mnd.iam.domain.authentication.dto.SignedInIdentity signInOrFail(FederatedSignInService signIn,
      String registration, String subject, String issuer) {
    try {
      return signIn.signIn(registration, subject, issuer);
    } catch (SignInRefusedException refusal) {
      throw new SignInFailureHandler.SignInFailure(refusal);
    }
  }
}
