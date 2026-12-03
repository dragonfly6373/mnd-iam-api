package com.mnd.iam.domain.apikey.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.domain.apikey.dto.ApiKeyView;
import com.mnd.iam.domain.apikey.dto.CreatedApiKey;
import com.mnd.iam.domain.apikey.service.StoreApiKeyContract;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Publishable-key routes for a person with {@code store.api_keys.manage} (ADR-038 D8, E05-T03). Only publishable keys:
 * there is no type in the request. Create and revoke carry the step-up proof in {@code X-Step-Up-Token}.
 */
@RestController
@RequestMapping("/iam/stores/{storeId}/api-keys")
public class StoreApiKeyController {

  static final String STEP_UP_HEADER = "X-Step-Up-Token";

  /** {@code POST} body: the title only. */
  public record CreateStoreApiKeyRequest(String title) {}

  private final StoreApiKeyContract keys;

  StoreApiKeyController(StoreApiKeyContract keys) {
    this.keys = keys;
  }

  @GetMapping
  public ApiResponse<List<ApiKeyView>> list(@AuthenticationPrincipal Jwt token, @PathVariable String storeId) {
    return ApiResponse.success(keys.listPublishable(token.getSubject(), storeId));
  }

  @PostMapping
  @ResponseStatus(HttpStatus.CREATED)
  public ApiResponse<CreatedApiKey> create(@AuthenticationPrincipal Jwt token, @PathVariable String storeId,
      @RequestBody(required = false) CreateStoreApiKeyRequest body,
      @RequestHeader(name = STEP_UP_HEADER, required = false) String stepUp) {
    if (body == null) {
      throw new BadRequestException("A request body is required");
    }
    return ApiResponse.success(keys.createPublishable(token.getSubject(), storeId, body.title(), stepUp));
  }

  @DeleteMapping("/{keyId}")
  public ApiResponse<ApiKeyView> revoke(@AuthenticationPrincipal Jwt token, @PathVariable String storeId,
      @PathVariable String keyId, @RequestHeader(name = STEP_UP_HEADER, required = false) String stepUp) {
    return ApiResponse.success(keys.revokePublishable(token.getSubject(), storeId, keyId, stepUp));
  }
}
