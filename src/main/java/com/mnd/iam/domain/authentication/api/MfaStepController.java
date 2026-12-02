package com.mnd.iam.domain.authentication.api;

import com.mnd.iam.common.exception.ApiException;
import com.mnd.iam.common.exception.UnauthorizedException;
import com.mnd.iam.domain.authentication.config.MfaStepGateFilter;
import com.mnd.iam.domain.authentication.dto.SignedInIdentity;
import com.mnd.iam.domain.mfa.service.TotpContract;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * The MFA step of the sign-in flow (E04-T01 OD3-A, ADR-004 D1, D2): one TOTP code or one recovery code, after the
 * federated sign-in and before the authorization code is issued. A wrong code, a locked factor, and a missing factor
 * all show the same message; the lockout (five failures, 15 minutes) lives in {@link TotpContract}. Success adds the
 * TOTP factor to the session principal and replays the saved authorization request.
 */
@Controller
class MfaStepController {

  private static final Logger log = LoggerFactory.getLogger(MfaStepController.class);

  private final TotpContract totp;
  private final HttpSessionRequestCache requests = new HttpSessionRequestCache();
  private final HttpSessionSecurityContextRepository contexts = new HttpSessionSecurityContextRepository();

  MfaStepController(TotpContract totp) {
    this.totp = totp;
  }

  @GetMapping(MfaStepGateFilter.MFA_PAGE)
  String page(Authentication authentication, Model model) {
    return form(model, false, false);
  }

  @PostMapping(MfaStepGateFilter.MFA_PAGE)
  String verify(Authentication authentication, HttpServletRequest request, HttpServletResponse response, Model model,
      @RequestParam(name = "code", required = false) String code,
      @RequestParam(name = "recoveryCode", required = false) String recoveryCode) throws IOException {
    if (!(authentication instanceof OAuth2AuthenticationToken token)
        || !SignedInIdentity.isSignedIn(token.getPrincipal())) {
      response.sendRedirect(request.getContextPath() + "/login");
      return null;
    }
    String identity = SignedInIdentity.authIdentityId(token.getPrincipal());
    boolean hasCode = code != null && !code.isBlank();
    boolean hasRecovery = recoveryCode != null && !recoveryCode.isBlank();
    if (hasCode == hasRecovery) {
      // Exactly one of the two is needed (TotpContract.verifyLogin).
      return form(model, true, false);
    }
    try {
      totp.verifyLogin(identity, hasCode ? code : null, hasRecovery ? recoveryCode : null);
    } catch (UnauthorizedException refused) {
      // The factor service logs the failure and the lock (WARNING); the page never says which.
      return form(model, true, false);
    } catch (ApiException unavailable) {
      log.error("auth.mfa.step.unavailable status={}", unavailable.getStatus().value());
      return form(model, false, true);
    }
    Instant now = Instant.now();
    OidcUser upgraded = SignedInIdentity.withTotp((OidcUser) token.getPrincipal(), now);
    OAuth2AuthenticationToken elevated =
        new OAuth2AuthenticationToken(upgraded, upgraded.getAuthorities(), token.getAuthorizedClientRegistrationId());
    SecurityContext context = SecurityContextHolder.createEmptyContext();
    context.setAuthentication(elevated);
    SecurityContextHolder.setContext(context);
    contexts.saveContext(context, request, response);
    log.info("auth.mfa.step.passed");
    SavedRequest saved = requests.getRequest(request, response);
    requests.removeRequest(request, response);
    response.sendRedirect(saved == null ? request.getContextPath() + "/login" : saved.getRedirectUrl());
    return null;
  }

  private String form(Model model, boolean failed, boolean unavailable) {
    model.addAttribute("failed", failed);
    model.addAttribute("unavailable", unavailable);
    return "mfa";
  }
}
