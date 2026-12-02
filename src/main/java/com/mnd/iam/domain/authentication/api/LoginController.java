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

  private final SignInProviders providers;

  LoginController(SignInProviders providers) {
    this.providers = providers;
  }

  @GetMapping("/login")
  String login(Authentication authentication, Model model,
      @org.springframework.web.bind.annotation.RequestParam(name = "error", required = false) String error) {
    model.addAttribute("providers", providers.list());
    model.addAttribute("failed", error != null);
    model.addAttribute("signedIn", authentication != null && SignedInIdentity.isSignedIn(authentication.getPrincipal()));
    return "login";
  }
}
