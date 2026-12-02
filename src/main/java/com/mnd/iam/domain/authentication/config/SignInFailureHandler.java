package com.mnd.iam.domain.authentication.config;

import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.authentication.service.SignInRefusedException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.Logger;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;

/**
 * A failed upstream sign-in goes back to the sign-in page with a generic message, never the cause
 * (no account enumeration). A refusal by this service was already logged by
 * {@code FederatedSignInService}; any other failure (bad state, nonce, signature, or code) is a
 * rejected security input and logs {@code WARNING} here with the error code only.
 */
final class SignInFailureHandler implements AuthenticationFailureHandler {

  private static final Logger audit = AuditLoggers.get("authentication", "login");

  @Override
  public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
      AuthenticationException exception) throws IOException {
    boolean refused = exception.getCause() instanceof SignInRefusedException
        || exception instanceof SignInFailure;
    if (!refused) {
      String code = exception instanceof OAuth2AuthenticationException oauth && oauth.getError() != null
          ? oauth.getError().getErrorCode() : exception.getClass().getSimpleName();
      audit.warn("auth.login.failed path={} reason=upstreamRejected error={}", LogSafe.id(request.getRequestURI()),
          LogSafe.id(code));
    }
    String code = exception.getCause() instanceof SignInRefusedException refusal ? refusal.publicCode() : null;
    // The public code is one of a fixed set of invite_* values; the page maps it to a message and shows nothing else.
    response.sendRedirect(request.getContextPath() + "/login?error" + (code == null ? "" : "=" + code));
  }

  /** Marks an exception that carries a refusal this service has already logged. */
  static final class SignInFailure extends OAuth2AuthenticationException {
    SignInFailure(SignInRefusedException refusal) {
      super(new org.springframework.security.oauth2.core.OAuth2Error("sign_in_refused"), refusal);
    }
  }
}
