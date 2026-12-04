package com.mnd.iam.domain.authentication.config;

import com.mnd.iam.domain.authentication.dto.InviteContext;
import com.mnd.iam.domain.authentication.service.FederatedSignInService;
import com.mnd.iam.domain.authentication.service.SignInRefusedException;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * Where an upstream sign-in becomes an identity of this service (E03-T03). OIDC providers use the
 * verified ID token's subject and issuer, with no UserInfo call. Plain OAuth2 providers (Facebook)
 * fetch the user once and use the configured user-name attribute as the subject. Either way the
 * returned principal is {@link com.mnd.iam.domain.authentication.dto.SignedInIdentity}: no upstream
 * attribute or token reaches the session.
 *
 * <p>An invitation (ADR-004 D6) rides the saved authorization request as {@code invite_token}; it is read from the
 * session's saved request and handed to the sign-in with the ID token's email claims. A plain OAuth2 provider has no
 * verified email, so it cannot accept one (D9).
 */
@Configuration(proxyBeanMethods = false)
class FederatedUserConfiguration {

  /** The additional authorization-request parameter that carries an invitation token. */
  static final String INVITE_PARAMETER = "invite_token";

  @Bean
  OAuth2UserService<OidcUserRequest, OidcUser> federatedOidcUserService(FederatedSignInService signIn) {
    return request -> {
      String registration = request.getClientRegistration().getRegistrationId();
      var idToken = request.getIdToken();
      String issuer = idToken.getIssuer() == null ? null : idToken.getIssuer().toString();
      Map<String, Object> claims = idToken.getClaims();
      String token = inviteToken();
      String clientId = savedClientId();
      InviteContext invite = token == null ? null : new InviteContext(token, claimText(claims, "email"),
          verified(claims.get("email_verified")), claimText(claims, "given_name"), claimText(claims, "family_name"));
      return signInOrFail(signIn, registration, idToken.getSubject(), issuer, invite, clientId);
    };
  }

  @Bean
  OAuth2UserService<OAuth2UserRequest, OAuth2User> federatedOAuth2UserService(FederatedSignInService signIn,
      UpstreamAdapters adapters) {
    OAuth2UserService<OAuth2UserRequest, OAuth2User> fetch = adapters.userFetcher();
    return request -> {
      OAuth2User upstream = fetch.loadUser(request);
      String registration = request.getClientRegistration().getRegistrationId();
      String token = inviteToken();
      InviteContext invite = token == null ? null : new InviteContext(token, null, false, null, null);
      return signInOrFail(signIn, registration, upstream.getName(), request.getClientRegistration()
          .getProviderDetails().getIssuerUri(), invite, savedClientId());
    };
  }

  private static OidcUser signInOrFail(FederatedSignInService signIn,
      String registration, String subject, String issuer, InviteContext invite, String clientId) {
    try {
      return signIn.signIn(registration, subject, issuer, invite, clientId);
    } catch (SignInRefusedException refusal) {
      throw new SignInFailureHandler.SignInFailure(refusal);
    }
  }

  /** The {@code client_id} of the saved authorization request (the client this sign-in is for); {@code null} when none or repeated. */
  static String savedClientId() {
    RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
    if (!(attributes instanceof ServletRequestAttributes servlet)) {
      return null;
    }
    SavedRequest saved = new HttpSessionRequestCache().getRequest(servlet.getRequest(), null);
    String[] values = saved == null ? null : saved.getParameterValues("client_id");
    return values != null && values.length == 1 && !values[0].isBlank() ? values[0] : null;
  }

  /** The invitation of the saved authorization request; {@code null} when none. A repeated parameter is an unusable token. */
  static String inviteToken() {
    RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
    if (!(attributes instanceof ServletRequestAttributes servlet)) {
      return null;
    }
    HttpServletRequest request = servlet.getRequest();
    SavedRequest saved = new HttpSessionRequestCache().getRequest(request, null);
    String[] values = saved == null ? null : saved.getParameterValues(INVITE_PARAMETER);
    if (values == null || values.length == 0 || (values.length == 1 && values[0].isBlank())) {
      return null;
    }
    return values.length == 1 ? values[0] : "";
  }

  private static String claimText(Map<String, Object> claims, String name) {
    return claims.get(name) instanceof String text ? text : null;
  }

  /** {@code email_verified} is a boolean, or the text {@code "true"} at some providers. */
  private static boolean verified(Object value) {
    return Boolean.TRUE.equals(value) || (value instanceof String text && "true".equalsIgnoreCase(text));
  }
}
