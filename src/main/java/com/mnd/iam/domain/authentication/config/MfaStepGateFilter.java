package com.mnd.iam.domain.authentication.config;

import com.mnd.iam.domain.authentication.dto.SignedInIdentity;
import com.mnd.iam.domain.mfa.service.MfaStatusContract;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Gate of chain 1 in front of the authorization endpoint (E04-T01 OD3-A, ADR-004 D1, D2): a signed-in person whose
 * identity has an enabled TOTP factor and whose session has not passed the TOTP or recovery-code step is sent to
 * {@value #MFA_PAGE} before any authorization code is issued. The request is saved and replayed after the step. It is
 * not a servlet-container filter bean: chain 1 adds it, so it only ever sees chain 1's requests.
 */
public final class MfaStepGateFilter extends OncePerRequestFilter {

  /** The MFA page of chain 2. */
  public static final String MFA_PAGE = "/login/mfa";

  private static final Logger log = LoggerFactory.getLogger(MfaStepGateFilter.class);

  private final MfaStatusContract mfa;
  private final String authorizationPath;
  private final RequestCache requests = new HttpSessionRequestCache();

  public MfaStepGateFilter(MfaStatusContract mfa, String authorizationPath) {
    this.mfa = mfa;
    this.authorizationPath = authorizationPath;
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    return !authorizationPath.equals(request.getRequestURI().substring(request.getContextPath().length()));
  }

  @Override
  protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    if (authentication instanceof OAuth2AuthenticationToken token && token.isAuthenticated()
        && SignedInIdentity.isSignedIn(token.getPrincipal())
        && !SignedInIdentity.hasTotp(token.getAuthorities())
        && mfa.hasEnabledFactor(SignedInIdentity.authIdentityId(token.getPrincipal()))) {
      requests.saveRequest(request, response);
      log.info("auth.mfa.required");
      response.sendRedirect(request.getContextPath() + MFA_PAGE);
      return;
    }
    chain.doFilter(request, response);
  }
}
