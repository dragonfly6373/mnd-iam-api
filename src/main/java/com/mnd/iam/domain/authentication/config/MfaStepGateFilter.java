package com.mnd.iam.domain.authentication.config;

import com.mnd.iam.domain.authentication.dto.SignedInIdentity;
import com.mnd.iam.domain.mfa.dto.DeviceCheck;
import com.mnd.iam.domain.mfa.service.MfaStatusContract;
import com.mnd.iam.domain.mfa.service.TrustedDeviceContract;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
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

  /** The new-device page of chain 2 (E04-T04). */
  public static final String DEVICE_PAGE = "/login/device";

  /** Session attribute (the identity id): the phone code was passed in this session without trusting the device. */
  public static final String DEVICE_STEP_PASSED = MfaStepGateFilter.class.getName() + ".DEVICE_STEP_PASSED";

  private final MfaStatusContract mfa;
  private final TrustedDeviceContract devices;
  private final String authorizationPath;
  private final RequestCache requests = new HttpSessionRequestCache();

  public MfaStepGateFilter(MfaStatusContract mfa, TrustedDeviceContract devices, String authorizationPath) {
    this.mfa = mfa;
    this.devices = devices;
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
        && SignedInIdentity.isSignedIn(token.getPrincipal()) && !SignedInIdentity.hasTotp(token.getAuthorities())) {
      String identity = SignedInIdentity.authIdentityId(token.getPrincipal());
      if (mfa.hasEnabledFactor(identity)) {
        requests.saveRequest(request, response);
        log.info("auth.mfa.required");
        response.sendRedirect(request.getContextPath() + MFA_PAGE);
        return;
      }
      // No factor: the new-device check (ADR-029 D1, D2). A TOTP step satisfies it, so it never runs after one. A code
      // passed in this session without trusting the device also satisfies it for this session only.
      HttpSession session = request.getSession(false);
      if (session != null && identity.equals(session.getAttribute(DEVICE_STEP_PASSED))) {
        chain.doFilter(request, response);
        return;
      }
      String presented = DeviceCookie.read(request);
      DeviceCheck check = devices.check(identity, presented, request.getHeader("User-Agent"));
      switch (check.outcome()) {
        case TRUSTED -> {
          if (presented != null) {
            DeviceCookie.write(request, response, presented);
          }
        }
        case NO_CHECK_POSSIBLE -> { }
        case CHALLENGE_REQUIRED -> {
          requests.saveRequest(request, response);
          log.info("auth.device.required");
          response.sendRedirect(request.getContextPath() + DEVICE_PAGE);
          return;
        }
      }
    }
    chain.doFilter(request, response);
  }
}
