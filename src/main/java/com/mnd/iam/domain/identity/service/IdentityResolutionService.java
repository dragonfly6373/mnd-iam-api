package com.mnd.iam.domain.identity.service;

import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.dto.AccountHolderContext;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.dto.ProvisionedIdentity;
import com.mnd.iam.domain.identity.dto.VerifiedIdentity;
import com.mnd.iam.domain.identity.model.AuthIdentity;
import com.mnd.iam.domain.identity.model.ProviderIdentity;
import com.mnd.iam.domain.identity.repository.AccountHolderRepository;
import com.mnd.iam.domain.identity.repository.AuthIdentityRepository;
import com.mnd.iam.domain.identity.repository.ProviderIdentityRepository;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

/**
 * {@link IdentityResolutionContract}: same lookups as store-api's {@code resolveVerifiedIdentity}
 * and {@code resolveActiveAccountHolder}; provisioning per E01-T02 D2. Provider-side subjects
 * (entity and external ids) and emails are never logged.
 */
@Service
class IdentityResolutionService implements IdentityResolutionContract, AccountHolderLookupContract {

  private static final Logger log = LoggerFactory.getLogger(IdentityResolutionService.class);
  private static final Logger audit = AuditLoggers.get("identity", "provisioning");

  private final ProviderIdentityRepository providerIdentities;
  private final AuthIdentityRepository authIdentities;
  private final AccountHolderRepository accountHolders;
  private final JsonMapper json;

  IdentityResolutionService(
      ProviderIdentityRepository providerIdentities,
      AuthIdentityRepository authIdentities,
      AccountHolderRepository accountHolders,
      JsonMapper json) {
    this.providerIdentities = providerIdentities;
    this.authIdentities = authIdentities;
    this.accountHolders = accountHolders;
    this.json = json;
  }

  @Override
  @Transactional(readOnly = true)
  public Optional<VerifiedIdentity> resolveVerifiedIdentity(String provider, String entityId) {
    log.debug("identity.verified.resolve provider={}", LogSafe.id(provider));
    if (isBlank(provider) || isBlank(entityId)) {
      log.info("identity.verified.resolved provider={} found=false reason=blankInput", LogSafe.id(provider));
      return Optional.empty();
    }
    Optional<VerifiedIdentity> identity = providerIdentities
        .findByProviderAndEntityIdAndDeletedAtIsNullAndAuthIdentity_DeletedAtIsNull(provider, entityId)
        .map(found -> new VerifiedIdentity(found.getId(), found.getAuthIdentity().getId(), found.getProvider()));
    log.info("identity.verified.resolved provider={} found={}", LogSafe.id(provider), identity.isPresent());
    return identity;
  }

  @Override
  @Transactional(readOnly = true)
  public java.util.List<String> activeAccountHolderIds(String authIdentityId) {
    log.debug("identity.accountHolder.ids.start identity={}", LogSafe.id(authIdentityId));
    if (isBlank(authIdentityId)) {
      return java.util.List.of();
    }
    java.util.List<String> ids = providerIdentities.findAllByAuthIdentity_IdAndDeletedAtIsNull(authIdentityId).stream()
        .flatMap(binding -> accountHolders
            .findByProviderIdAndExternalIdAndDeletedAtIsNull(binding.getProvider(), binding.getEntityId()).stream())
        .map(holder -> holder.getId())
        .distinct().sorted().toList();
    log.info("identity.accountHolder.ids identity={} count={}", LogSafe.id(authIdentityId), ids.size());
    return ids;
  }

  @Override
  @Transactional(readOnly = true)
  public Optional<AccountHolderContext> resolveActiveAccountHolder(String providerId, String externalId) {
    log.debug("identity.accountHolder.resolve provider={}", LogSafe.id(providerId));
    if (isBlank(providerId) || isBlank(externalId)) {
      log.info("identity.accountHolder.resolved provider={} found=false reason=blankInput", LogSafe.id(providerId));
      return Optional.empty();
    }
    Optional<AccountHolderContext> holder = accountHolders
        .findByProviderIdAndExternalIdAndDeletedAtIsNull(providerId, externalId)
        .map(found -> new AccountHolderContext(found.getId(), found.getProviderId(), found.getExternalId()));
    log.info("identity.accountHolder.resolved provider={} found={}", LogSafe.id(providerId), holder.isPresent());
    return holder;
  }

  @Override
  @Transactional
  public ProvisionedIdentity provisionFederatedIdentity(
      String provider, String entityId, IdentityProvenance provenance) {
    return provision(provider, entityId, provenance, false);
  }

  @Override
  @Transactional
  public ProvisionedIdentity provisionSelfRegisteredIdentity(
      String provider, String entityId, IdentityProvenance provenance) {
    return provision(provider, entityId, provenance, true);
  }

  @Override
  @Transactional
  public boolean ensureAccountHolder(String provider, String entityId) {
    if (isBlank(provider) || isBlank(entityId)) {
      throw new IllegalArgumentException("provider and entityId are required");
    }
    Optional<ProviderIdentity> binding = providerIdentities
        .findByProviderAndEntityIdAndDeletedAtIsNullAndAuthIdentity_DeletedAtIsNull(provider, entityId);
    if (binding.isEmpty()) {
      log.info("identity.accountHolder.ensure provider={} created=false reason=noActiveBinding", LogSafe.id(provider));
      return false;
    }
    boolean created = insertHolder(provider, entityId);
    if (created) {
      audit.info("identity.accountHolder.created provider={} authIdentity={} via=ensure", LogSafe.id(provider),
          binding.get().getAuthIdentity().getId());
    } else {
      log.debug("identity.accountHolder.ensure provider={} created=false reason=exists", LogSafe.id(provider));
    }
    return created;
  }

  private boolean insertHolder(String provider, String entityId) {
    return accountHolders.insertIfAbsent(UUID.randomUUID().toString(), provider, entityId) == 1;
  }

  private ProvisionedIdentity provision(
      String provider, String entityId, IdentityProvenance provenance, boolean withHolder) {
    if (isBlank(provider) || isBlank(entityId)) {
      throw new IllegalArgumentException("provider and entityId are required");
    }
    if (provenance == null) {
      throw new IllegalArgumentException("provenance is required");
    }
    log.debug("identity.provision.start provider={} via={}", LogSafe.id(provider), LogSafe.id(provenance.via()));

    Optional<ProviderIdentity> existing = providerIdentities.findByProviderAndEntityId(provider, entityId);
    if (existing.isPresent()) {
      ProviderIdentity found = existing.get();
      if (!found.isActive()) {
        audit.warn("identity.provision.refused provider={} providerIdentity={} authIdentity={} reason=deactivated",
            LogSafe.id(provider), found.getId(), found.getAuthIdentity().getId());
        throw new ConflictException("This identity has been deactivated");
      }
      log.info("identity.provision.existing provider={} authIdentity={}", LogSafe.id(provider),
          found.getAuthIdentity().getId());
      if (withHolder && insertHolder(provider, entityId)) {
        audit.info("identity.accountHolder.created provider={} authIdentity={} via=ensure", LogSafe.id(provider),
            found.getAuthIdentity().getId());
      }
      return new ProvisionedIdentity(found.getAuthIdentity().getId(), found.getId(), found.getProvider(), false);
    }

    AuthIdentity identity = new AuthIdentity(UUID.randomUUID().toString(), appMetadata(provenance));
    ProviderIdentity binding = new ProviderIdentity(UUID.randomUUID().toString(), provider, entityId, identity);
    try {
      authIdentities.save(identity);
      providerIdentities.saveAndFlush(binding);
    } catch (DataIntegrityViolationException exception) {
      log.info("identity.provision.conflict provider={} reason=concurrentProvisioning", LogSafe.id(provider));
      throw new ConflictException("This identity is already being provisioned");
    }
    audit.info("identity.provisioned provider={} authIdentity={} providerIdentity={} via={}",
        LogSafe.id(provider), identity.getId(), binding.getId(), LogSafe.id(provenance.via()));
    if (withHolder && insertHolder(provider, entityId)) {
      audit.info("identity.accountHolder.created provider={} authIdentity={} via=selfRegistration",
          LogSafe.id(provider), identity.getId());
    }
    return new ProvisionedIdentity(identity.getId(), binding.getId(), provider, true);
  }

  /** Provenance only: never the email, the subject, or names (source OD3). */
  private String appMetadata(IdentityProvenance provenance) {
    Map<String, String> metadata = new LinkedHashMap<>();
    metadata.put("provisionedVia", provenance.via());
    if (provenance.reference() != null) {
      metadata.put("reference", provenance.reference());
    }
    if (provenance.issuer() != null) {
      metadata.put("issuer", provenance.issuer());
    }
    return json.writeValueAsString(metadata);
  }

  private static boolean isBlank(String value) {
    return value == null || value.isBlank();
  }
}
