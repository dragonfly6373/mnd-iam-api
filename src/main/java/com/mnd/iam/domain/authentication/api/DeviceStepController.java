package com.mnd.iam.domain.authentication.api;

import com.mnd.iam.common.exception.ApiException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.domain.authentication.config.DeviceCookie;
import com.mnd.iam.domain.authentication.config.MfaStepGateFilter;
import com.mnd.iam.domain.authentication.dto.SignedInIdentity;
import com.mnd.iam.domain.mfa.dto.IssuedDevice;
import com.mnd.iam.domain.mfa.dto.StepUpOtpRequest;
import com.mnd.iam.domain.mfa.service.TrustedDeviceContract;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * The new-device step of the sign-in flow (E04-T04, ADR-029 D1, D2): a person with a verified account phone on a device
 * that has not passed a phone code gets a code at that phone, before the authorization code is issued. Sending is a
 * {@code POST} (a page load never sends a message); the pending challenge lives in the session. Success sets the
 * {@code IAM_DEVICE} cookie (only when the user ticked "trust this device", unticked by default) and replays the saved authorization request. A wrong, expired, or used code shows one
 * message; the OTP engine owns the attempt limit (three) and the send limits.
 */
@Controller
class DeviceStepController {

  private static final Logger log = LoggerFactory.getLogger(DeviceStepController.class);
  private static final String CHALLENGE = DeviceStepController.class.getName() + ".CHALLENGE";
  private static final String MASKED = DeviceStepController.class.getName() + ".MASKED";

  private final TrustedDeviceContract devices;
  private final HttpSessionRequestCache requests = new HttpSessionRequestCache();

  DeviceStepController(TrustedDeviceContract devices) {
    this.devices = devices;
  }

  @GetMapping(MfaStepGateFilter.DEVICE_PAGE)
  String page(HttpSession session, Model model) {
    return form(model, session.getAttribute(CHALLENGE) != null, (String) session.getAttribute(MASKED), null);
  }

  @PostMapping(MfaStepGateFilter.DEVICE_PAGE + "/send")
  String send(Authentication authentication, HttpServletRequest request, HttpServletResponse response, HttpSession session,
      Model model) throws IOException {
    String identity = identity(authentication);
    if (identity == null) {
      response.sendRedirect(request.getContextPath() + "/login");
      return null;
    }
    try {
      StepUpOtpRequest sent = devices.requestChallenge(identity);
      // Plain strings: the session is serialized by Spring Session JDBC.
      session.setAttribute(CHALLENGE, sent.challengeId());
      session.setAttribute(MASKED, sent.maskedPhone());
    } catch (ConflictException noPhone) {
      // Nothing to verify against: let the authorization request run its check again.
      return replay(request, response);
    } catch (ApiException refused) {
      log.info("auth.device.send.refused status={}", refused.getStatus().value());
      return form(model, false, null, refused.getStatus() == HttpStatus.TOO_MANY_REQUESTS ? "tooMany" : "unavailable");
    }
    response.sendRedirect(request.getContextPath() + MfaStepGateFilter.DEVICE_PAGE);
    return null;
  }

  @PostMapping(MfaStepGateFilter.DEVICE_PAGE)
  String verify(Authentication authentication, HttpServletRequest request, HttpServletResponse response, HttpSession session,
      Model model, @RequestParam(name = "code", required = false) String code,
      @RequestParam(name = "trustDevice", required = false) String trustDevice) throws IOException {
    String identity = identity(authentication);
    String challenge = (String) session.getAttribute(CHALLENGE);
    if (identity == null) {
      response.sendRedirect(request.getContextPath() + "/login");
      return null;
    }
    if (challenge == null) {
      response.sendRedirect(request.getContextPath() + MfaStepGateFilter.DEVICE_PAGE);
      return null;
    }
    Optional<IssuedDevice> device;
    try {
      device = devices.completeChallenge(identity, challenge, code, request.getHeader("User-Agent"),
          "true".equals(trustDevice));
    } catch (ApiException refused) {
      // The engine logs the reason (WARNING for a wrong code); the page never says which.
      int status = refused.getStatus().value();
      if (status != HttpStatus.BAD_REQUEST.value()) {
        session.removeAttribute(CHALLENGE);
        session.removeAttribute(MASKED);
        challenge = null;
      }
      return form(model, challenge != null, (String) session.getAttribute(MASKED), "failed");
    }
    session.removeAttribute(CHALLENGE);
    session.removeAttribute(MASKED);
    // Only an explicit, ticked choice trusts the device (user decision 2026-12-03); the code still counts for this session.
    device.ifPresent(trusted -> DeviceCookie.write(request, response, trusted.deviceToken()));
    session.setAttribute(MfaStepGateFilter.DEVICE_STEP_PASSED, identity);
    log.info("auth.device.step.passed");
    return replay(request, response);
  }

  private String replay(HttpServletRequest request, HttpServletResponse response) throws IOException {
    SavedRequest saved = requests.getRequest(request, response);
    requests.removeRequest(request, response);
    response.sendRedirect(saved == null ? request.getContextPath() + "/login" : saved.getRedirectUrl());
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
    return "device";
  }
}
