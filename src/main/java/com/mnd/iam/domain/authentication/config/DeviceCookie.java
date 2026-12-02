package com.mnd.iam.domain.authentication.config;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;

/**
 * The browser's trusted-device token (E04-T04): {@code IAM_DEVICE}, {@code HttpOnly}, {@code SameSite=Lax}, {@code Secure}
 * on a secure request, scoped to {@code /oauth2} (the authorization endpoint reads it; nothing else needs it), 30 days.
 * The value is a device token: it is never logged.
 */
public final class DeviceCookie {

  public static final String NAME = "IAM_DEVICE";
  private static final Duration MAX_AGE = Duration.ofDays(30);

  private DeviceCookie() {}

  public static String read(HttpServletRequest request) {
    Cookie[] cookies = request.getCookies();
    if (cookies != null) {
      for (Cookie cookie : cookies) {
        if (NAME.equals(cookie.getName())) {
          return cookie.getValue();
        }
      }
    }
    return null;
  }

  public static void write(HttpServletRequest request, HttpServletResponse response, String token) {
    response.addHeader(HttpHeaders.SET_COOKIE, ResponseCookie.from(NAME, token).httpOnly(true).secure(request.isSecure())
        .sameSite("Lax").path(request.getContextPath() + "/oauth2").maxAge(MAX_AGE).build().toString());
  }
}
