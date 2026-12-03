package com.mnd.iam.domain.rbac.api;

import com.mnd.iam.common.api.ApiResponse;
import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.domain.rbac.dto.StoreDirectoryPushResponse;
import com.mnd.iam.domain.rbac.dto.StoreDirectoryPushRequest;
import com.mnd.iam.domain.rbac.dto.StoreStatus;
import com.mnd.iam.domain.rbac.service.StoreRoleProvisioningContract;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The store lifecycle push of store-api (ADR-003 D5): {@code PUT /system/store-directory/{storeId}}. Chain 3 admits
 * only a client-credentials token with scope {@code iam.store_directory.write}. Idempotent: an equal or older
 * change answers {@code 200} with outcome {@code STALE} or {@code UNCHANGED}, so a retry is safe.
 */
@RestController
@RequestMapping("/system/store-directory")
public class StoreDirectoryController {

  private final StoreRoleProvisioningContract directory;

  StoreDirectoryController(StoreRoleProvisioningContract directory) {
    this.directory = directory;
  }

  @PutMapping("/{storeId}")
  public ApiResponse<StoreDirectoryPushResponse> push(@PathVariable String storeId,
      @RequestBody StoreDirectoryPushRequest request) {
    StoreStatus status = StoreStatus.fromCode(request.status())
        .orElseThrow(() -> new BadRequestException("status must be 'active' or 'deactivated'"));
    return ApiResponse.success(directory.push(storeId, status, request.changedAt(), request.ownerIdentityId()));
  }
}
