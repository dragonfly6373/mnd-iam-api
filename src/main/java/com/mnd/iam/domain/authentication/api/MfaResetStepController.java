package com.mnd.iam.domain.authentication.api;

import com.mnd.iam.common.exception.ApiException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.domain.authentication.config.MfaStepGateFilter;
import com.mnd.iam.domain.authentication.dto.SignedInIdentity;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import com.mnd.iam.domain.mfa.service.MfaResetContract;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Self-service MFA reset for a lost device (E04-T06, user decision 2026-12-03, Q18), reached from the MFA page: a code is
 * sent to the verified account phone ({@code POST}, a page load never sends), and a correct code removes the authenticator
 * and the recovery codes, revokes every token and trusted device, and ends every session, this one included. The person
 * signs in again and enrolls a new authenticator. A wrong, expired, or used code shows one message.
 */
@Controller
class MfaResetStepController {

  static final String RESET_PAGE = MfaStepGateFilter.MFA_PAGE + "/reset";

  private static final Logger log = LoggerFactory.getLogger(MfaResetStepController.class);
  private static final String CHALLENGE = MfaResetStepController.class.getName() + ".CHALLENGE";
  private static final String MASKED = MfaResetStepController.class.getName() + ".MASKED";

  private final MfaResetContract reset;

  MfaResetStepController(MfaResetContract reset) {
    this.reset = reset;
  }

  @GetMapping(RESET_PAGE)
  String page(HttpSession session, Model model) {
    return form(model, session.getAttribute(CHALLENGE) != null, (String) session.getAttribute(MASKED), null);
  }

  @PostMapping(RESET_PAGE + "/send")
  String send(Authentication authentication, HttpServletRequest request, HttpServletResponse response, HttpSession session,
      Model model) throws IOException {
    String identity = identity(authentication);
    if (identity == null) {
      response.sendRedirect(request.getContextPath() + "/login");
      return null;
    }
    try {
      StepUpOtpRequest sent = reset.requestSelfServiceCode(identity);
      // Plain strings: the session is serialized by Spring Session JDBC.
      session.setAttribute(CHALLENGE, sent.challengeId());
      session.setAttribute(MASKED, sent.maskedPhone());
    } catch (ConflictException unavailable) {
      return form(model, false, null, "noPhone");
    } catch (ApiException refused) {
      log.info("auth.mfa.reset.send.refused status={}", refused.getStatus().value());
      return form(model, false, null, refused.getStatus() == HttpStatus.TOO_MANY_REQUESTS ? "tooMany" : "unavailable");
    }
    response.sendRedirect(request.getContextPath() + RESET_PAGE);
    return null;
  }

  @PostMapping(RESET_PAGE)
  String verify(Authentication authentication, HttpServletRequest request, HttpServletResponse response, HttpSession session,
      Model model, @RequestParam(name = "code", required = false) String code) throws IOException {
    String identity = identity(authentication);
    String challenge = (String) session.getAttribute(CHALLENGE);
    if (identity == null) {
      response.sendRedirect(request.getContextPath() + "/login");
      return null;
    }
    if (challenge == null) {
      response.sendRedirect(request.getContextPath() + RESET_PAGE);
      return null;
    }
    try {
      reset.completeSelfService(identity, challenge, code);
    } catch (ApiException refused) {
      // The engine logs the reason (WARNING for a wrong code); the page never says which.
      if (refused.getStatus().value() != HttpStatus.BAD_REQUEST.value()) {
        session.removeAttribute(CHALLENGE);
        session.removeAttribute(MASKED);
        challenge = null;
      }
      return form(model, challenge != null, (String) session.getAttribute(MASKED), "failed");
    }
    // Every session of the identity is already gone in the store; end this one in the container too.
    session.invalidate();
    SecurityContextHolder.clearContext();
    log.info("auth.mfa.reset.completed");
    response.sendRedirect(request.getContextPath() + "/login?mfaReset");
    return null;
  }

  private static String identity(Authentication authentication) {
    return authentication instanceof OAuth2AuthenticationToken token && SignedInIdentity.isSignedIn(token.getPrincipal())
        ? SignedInIdentity.authIdentityId(token.getPrincipal()) : null;
  }

  private static String form(Model model, boolean sent, String maskedPhone, String problem) {
    model.addAttribute("sent", sent);
    model.addAttribute("maskedPhone", sent ? maskedPhone : null);
    model.addAttribute("problem", problem);
    return "mfa-reset";
  }
}
