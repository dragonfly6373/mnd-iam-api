package com.mnd.iam.domain.authentication.api;

import com.mnd.iam.domain.authentication.dto.SignedInIdentity;
import com.mnd.iam.domain.authentication.service.SignInProviders;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/** The sign-in page (E03-T03, chain 2): upstream providers only, no password form (OD10). */
@Controller
class LoginController {

  /** The only reasons the page explains (ADR-004 D10); any other value of the parameter is a plain failure. */
  private static final java.util.Map<String, String> INVITE_MESSAGES = java.util.Map.of(
      "invite_unknown", "This invitation link is not valid.",
      "invite_expired", "This invitation has expired. Ask for a new one.",
      "invite_revoked", "This invitation was replaced or withdrawn. Ask for a new one.",
      "invite_already_used", "This invitation was already used.",
      "invite_email_mismatch", "The account you signed in with does not use the invited email address.",
      "invite_email_unverified", "The account you signed in with has no verified email address.",
      "invite_roles_gone", "The roles in this invitation no longer exist. Ask for a new one.",
      "invite_identity_deactivated", "This account was deactivated and cannot accept invitations.",
      "invite_conflict", "This invitation cannot be accepted because the email already has an account.");

  private final SignInProviders providers;

  LoginController(SignInProviders providers) {
    this.providers = providers;
  }

  @GetMapping("/login")
  String login(Authentication authentication, Model model,
      @org.springframework.web.bind.annotation.RequestParam(name = "error", required = false) String error,
      @org.springframework.web.bind.annotation.RequestParam(name = "mfaReset", required = false) String mfaReset) {
    model.addAttribute("mfaReset", mfaReset != null);
    model.addAttribute("providers", providers.list());
    model.addAttribute("failed", error != null);
    model.addAttribute("reason", error == null ? null : INVITE_MESSAGES.get(error));
    model.addAttribute("signedIn", authentication != null && SignedInIdentity.isSignedIn(authentication.getPrincipal()));
    return "login";
  }
}
