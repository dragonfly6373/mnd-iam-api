package com.mnd.iam.domain.sso.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.http.HttpStatus;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.http.converter.OAuth2ErrorHttpMessageConverter;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2ErrorAuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;

/**
 * Token-endpoint errors (E03-T02 F36): {@code temporarily_unavailable} (no usable signing key) is
 * {@code 503} with the OAuth2 error body and no stack trace; every other error keeps the module's
 * {@code 400} handler.
 */
final class TokenErrorResponseHandler implements AuthenticationFailureHandler {

  private final AuthenticationFailureHandler standard = new OAuth2ErrorAuthenticationFailureHandler();
  private final HttpMessageConverter<OAuth2Error> errors = new OAuth2ErrorHttpMessageConverter();

  @Override
  public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
      AuthenticationException exception) throws IOException, jakarta.servlet.ServletException {
    if (exception instanceof OAuth2AuthenticationException oauth2
        && OAuth2ErrorCodes.TEMPORARILY_UNAVAILABLE.equals(oauth2.getError().getErrorCode())) {
      ServletServerHttpResponse http = new ServletServerHttpResponse(response);
      http.setStatusCode(HttpStatus.SERVICE_UNAVAILABLE);
      errors.write(oauth2.getError(), null, http);
      return;
    }
    standard.onAuthenticationFailure(request, response, exception);
  }
}
