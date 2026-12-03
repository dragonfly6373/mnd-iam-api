package com.mnd.iam.domain.sso.service;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.domain.mfa.service.StepUpContract;
import com.mnd.iam.domain.rbac.dto.PlatformPermission;
import com.mnd.iam.domain.rbac.service.PermissionResolutionContract;
import com.mnd.iam.domain.sso.dto.MachineClientCredentials;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * {@link MachineClientAdministrationContract}. The change and the proof's consumption share one transaction, so a refused
 * change (a taken client id, an unknown store) keeps the proof usable and a refused proof leaves nothing registered.
 * The registration itself is logged by {@link MachineClientService} ({@code NOTICE audit.sso.machine_client}); a refused
 * caller is {@code WARNING}.
 */
@Service
class MachineClientAdministrationService implements MachineClientAdministrationContract {

  private static final Logger log = LoggerFactory.getLogger(MachineClientAdministrationService.class);
  private static final Logger audit = AuditLoggers.get("sso", "machine_client");

  private final MachineClientContract clients;
  private final PermissionResolutionContract permissions;
  private final StepUpContract stepUp;

  MachineClientAdministrationService(MachineClientContract clients, PermissionResolutionContract permissions,
      StepUpContract stepUp) {
    this.clients = clients;
    this.permissions = permissions;
    this.stepUp = stepUp;
  }

  @Override
  @Transactional
  public MachineClientCredentials registerServiceClient(String actorId, String clientId, Set<String> scopes,
      String stepUpProof) {
    requireManager(actorId);
    if (scopes == null || scopes.isEmpty() || !GRANTABLE_SCOPES.containsAll(scopes)) {
      log.info("sso.machineClient.admin.rejected status=400 reason=scopeNotGrantable actor={}", LogSafe.id(actorId));
      throw new BadRequestException("scopes: only " + GRANTABLE_SCOPES.stream().sorted().toList() + " can be granted");
    }
    consume(actorId, clientId, stepUpProof);
    return clients.registerServiceClient(actorId, clientId, scopes);
  }

  @Override
  @Transactional
  public MachineClientCredentials registerPosClient(String actorId, String clientId, String storeId, String stepUpProof) {
    requireManager(actorId);
    consume(actorId, clientId, stepUpProof);
    return clients.registerPosClient(actorId, clientId, storeId);
  }

  @Override
  @Transactional
  public void registerMiniAppClient(String actorId, String clientId, String stepUpProof) {
    requireManager(actorId);
    consume(actorId, clientId, stepUpProof);
    clients.registerMiniAppClient(actorId, clientId);
  }

  @Override
  @Transactional
  public MachineClientCredentials rotateSecret(String actorId, String clientId, String stepUpProof) {
    requireManager(actorId);
    consume(actorId, clientId, stepUpProof);
    return clients.rotateSecret(actorId, clientId);
  }

  private void requireManager(String actorId) {
    if (!permissions.resolve(actorId).platformPermissions().contains(PlatformPermission.PLATFORM_IAM_CLIENTS_MANAGE.code())) {
      audit.warn("sso.machineClient.admin.rejected actor={} reason=missingPermission", LogSafe.id(actorId));
      throw new ForbiddenException("The platform.iam.clients.manage permission is required");
    }
  }

  private void consume(String actorId, String clientId, String stepUpProof) {
    if (clientId == null || clientId.isBlank()) {
      throw new BadRequestException("clientId: is required");
    }
    stepUp.consume(actorId, StepUpAction.PLATFORM_ROLE_CHANGE, MachineClientAdministrationContract.stepUpTarget(clientId),
        stepUpProof);
  }
}
