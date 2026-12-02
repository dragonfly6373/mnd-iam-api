package com.mnd.iam.domain.mfa.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.domain.mfa.dto.TrustedDeviceView;
import com.mnd.iam.domain.mfa.service.TrustedDeviceContract;
import java.util.List;
import java.util.Map;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

/** Device management (E04-T04, chain 3, a person's token only): list and revoke the caller's own trusted devices. */
@RestController
public class TrustedDeviceController {

  private final TrustedDeviceContract devices;

  TrustedDeviceController(TrustedDeviceContract devices) {
    this.devices = devices;
  }

  @GetMapping("/auth/devices")
  public ApiResponse<List<TrustedDeviceView>> list(@AuthenticationPrincipal Jwt token) {
    return ApiResponse.success(devices.list(token.getSubject()));
  }

  @DeleteMapping("/auth/devices/{deviceId}")
  public ApiResponse<Map<String, Boolean>> revoke(@AuthenticationPrincipal Jwt token, @PathVariable String deviceId) {
    devices.revoke(token.getSubject(), deviceId);
    return ApiResponse.success(Map.of("revoked", true));
  }
}
