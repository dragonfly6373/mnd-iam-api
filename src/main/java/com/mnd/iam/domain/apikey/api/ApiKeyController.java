package com.mnd.iam.domain.apikey.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.domain.apikey.dto.ApiKeyPrincipal;
import com.mnd.iam.domain.apikey.dto.ApiKeyType;
import com.mnd.iam.domain.apikey.dto.ApiKeyView;
import com.mnd.iam.domain.apikey.dto.CreateApiKeyRequest;
import com.mnd.iam.domain.apikey.dto.CreatedApiKey;
import com.mnd.iam.domain.apikey.service.ApiKeyContract;
import java.util.List;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Key management (E05-T01, store-api SAD §11): a secret key manages the keys of its own creator. Chain 3 admits only an
 * authenticated secret key to these routes; a publishable key, a person, and a machine are {@code 403}. The creator
 * of a key is the creator of the key that calls.
 */
@RestController
public class ApiKeyController {

  private final ApiKeyContract keys;

  ApiKeyController(ApiKeyContract keys) {
    this.keys = keys;
  }

  @PostMapping("/keys")
  public ApiResponse<CreatedApiKey> create(@AuthenticationPrincipal ApiKeyPrincipal caller,
      @RequestBody(required = false) CreateApiKeyRequest body) {
    if (body == null) {
      throw new BadRequestException("A request body is required");
    }
    ApiKeyType type = ApiKeyType.fromRequest(body.type());
    return ApiResponse.success(keys.create(caller.creatorId(), body.title(), type));
  }

  @GetMapping("/keys")
  public ApiResponse<List<ApiKeyView>> list(@AuthenticationPrincipal ApiKeyPrincipal caller) {
    return ApiResponse.success(keys.list(caller.creatorId()));
  }

  @DeleteMapping("/keys/{keyId}")
  public ApiResponse<ApiKeyView> revoke(@AuthenticationPrincipal ApiKeyPrincipal caller, @PathVariable String keyId) {
    return ApiResponse.success(keys.revoke(caller.creatorId(), keyId));
  }
}
