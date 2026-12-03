package com.mnd.iam.domain.authentication.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ServiceUnavailableException;
import com.mnd.iam.domain.authentication.dto.ZaloLocation;
import com.mnd.iam.domain.authentication.dto.ZaloLocationRequest;
import com.mnd.iam.domain.authentication.service.ZaloMiniAppLocationContract;
import com.mnd.iam.domain.authentication.service.ZaloSignInException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * {@code POST /system/zalo-mini-app/location} (E03-T11, ADR-006 D9, store-api ADR-054): a downstream service (machine
 * client, scope {@code iam.zalo_location.resolve}) exchanges a Mini App access token and a location token for the
 * user's coordinates. The answer is the one place the coordinates leave this service, and nothing is stored.
 * {@code 400} for a missing field or a token Zalo refuses, {@code 503} when Zalo or the feature is unavailable.
 */
@RestController
public class ZaloLocationController {

  private final ZaloMiniAppLocationContract location;

  ZaloLocationController(ZaloMiniAppLocationContract location) {
    this.location = location;
  }

  @PostMapping("/system/zalo-mini-app/location")
  public ApiResponse<ZaloLocation> resolve(@RequestBody(required = false) ZaloLocationRequest body) {
    if (body == null || blank(body.zaloAccessToken()) || blank(body.locationToken())
        || body.zaloAccessToken().length() > ZaloLocationRequest.MAX_LENGTH
        || body.locationToken().length() > ZaloLocationRequest.MAX_LENGTH) {
      throw new BadRequestException("zaloAccessToken and locationToken are required (at most "
          + ZaloLocationRequest.MAX_LENGTH + " characters each)");
    }
    try {
      return ApiResponse.success(location.resolveLocation(body.zaloAccessToken(), body.locationToken()));
    } catch (ZaloSignInException e) {
      if (e.reason() == ZaloSignInException.Reason.UNAVAILABLE) {
        throw new ServiceUnavailableException("locationUnavailable");
      }
      throw new BadRequestException("locationTokenInvalid");
    }
  }

  private static boolean blank(String value) {
    return value == null || value.isBlank();
  }
}
