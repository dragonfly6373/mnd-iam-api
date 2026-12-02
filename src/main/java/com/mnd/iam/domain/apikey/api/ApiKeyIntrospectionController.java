package com.mnd.iam.domain.apikey.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.domain.apikey.dto.ApiKeyIntrospection;
import com.mnd.iam.domain.apikey.dto.ApiKeyIntrospectionBodies;
import com.mnd.iam.domain.apikey.service.ApiKeyContract;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Validation of API keys for downstream services (E05-T02, plan P5-A): an opaque key cannot be checked through the
 * JWKS, so a service holding a machine-client token with scope {@code iam.api_keys.introspect} asks here and may cache
 * the answer for the returned {@code cacheTtlSeconds}. The credential is in the body; it is never logged.
 */
@RestController
public class ApiKeyIntrospectionController {

  private final ApiKeyContract keys;

  ApiKeyIntrospectionController(ApiKeyContract keys) {
    this.keys = keys;
  }

  @PostMapping("/system/api-keys/introspection")
  public ApiResponse<ApiKeyIntrospection> introspect(@RequestBody(required = false) ApiKeyIntrospectionBodies.Introspect body) {
    if (body == null) {
      throw new BadRequestException("A request body is required");
    }
    return ApiResponse.success(keys.introspect(body.credential(), body.source()));
  }

  @GetMapping("/system/api-keys/{keyId}/active-publishable")
  public ApiResponse<ApiKeyIntrospectionBodies.ActivePublishable> activePublishable(@PathVariable String keyId) {
    return ApiResponse.success(new ApiKeyIntrospectionBodies.ActivePublishable(keys.isActivePublishableKey(keyId)));
  }
}
