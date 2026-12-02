package com.mnd.iam.domain.sso.config;

import com.mnd.iam.domain.identity.dto.UserProfileView;
import com.mnd.iam.domain.identity.service.UserProfileContract;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationToken;
import org.springframework.stereotype.Component;

/**
 * UserInfo claims (E03-T05): {@code sub} always; the {@code profile} scope adds {@code name}, {@code given_name},
 * {@code family_name}, and {@code picture}; the {@code email} scope adds {@code email}. A person without a staff
 * profile (a customer) gets {@code sub} only. No phone number, role, or permission is released here: permissions
 * are in the access token and in {@code GET /iam/me}. The values are never logged.
 */
@Component
class UserInfoMapper implements Function<OidcUserInfoAuthenticationContext, OidcUserInfo> {

  private static final Logger log = LoggerFactory.getLogger(UserInfoMapper.class);

  private final UserProfileContract profiles;

  UserInfoMapper(UserProfileContract profiles) {
    this.profiles = profiles;
  }

  @Override
  public OidcUserInfo apply(OidcUserInfoAuthenticationContext context) {
    OidcUserInfoAuthenticationToken authentication = context.getAuthentication();
    String subject = ((org.springframework.security.core.Authentication) authentication.getPrincipal()).getName();
    Set<String> scopes = context.getAccessToken().getScopes() == null ? Set.of() : context.getAccessToken().getScopes();
    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("sub", subject);
    UserProfileView profile = profiles.findActiveProfile(subject).orElse(null);
    if (profile != null) {
      if (scopes.contains("profile")) {
        put(claims, "given_name", profile.firstName());
        put(claims, "family_name", profile.lastName());
        put(claims, "name", fullName(profile));
        put(claims, "picture", profile.avatarUrl());
      }
      if (scopes.contains("email")) {
        put(claims, "email", profile.email());
      }
    }
    log.info("sso.userinfo.released claims={} profile={}", claims.size(), profile != null);
    return new OidcUserInfo(Collections.unmodifiableMap(claims));
  }

  private static String fullName(UserProfileView profile) {
    String joined = ((profile.firstName() == null ? "" : profile.firstName()) + " "
        + (profile.lastName() == null ? "" : profile.lastName())).strip();
    return joined.isEmpty() ? null : joined;
  }

  private static void put(Map<String, Object> claims, String name, String value) {
    if (value != null && !value.isBlank()) {
      claims.put(name, value);
    }
  }
}
