package com.mnd.iam.domain.identity.service;

import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.model.AuthIdentity;
import com.mnd.iam.domain.identity.model.ProviderIdentity;
import com.mnd.iam.domain.identity.repository.AuthIdentityRepository;
import com.mnd.iam.domain.identity.repository.ProviderIdentityRepository;
import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * {@link IdentityLinkContract}. Logging: {@code NOTICE} on {@code audit.identity.link} for a move; a refusal is {@code INFO}
 * with its reason; subjects and provider ids are never logged.
 */
@Service
class IdentityLinkService implements IdentityLinkContract {

  static final String MINI_APP = "zalo_mini_app";

  private static final Logger log = LoggerFactory.getLogger(IdentityLinkService.class);
  private static final Logger audit = AuditLoggers.get("identity", "link");

  private final AuthIdentityRepository identities;
  private final ProviderIdentityRepository providers;

  IdentityLinkService(AuthIdentityRepository identities, ProviderIdentityRepository providers) {
    this.identities = identities;
    this.providers = providers;
  }

  @Override
  @Transactional(readOnly = true)
  public List<String> activeProviders(String authIdentityId) {
    if (authIdentityId == null || authIdentityId.isBlank() || !identities.existsByIdAndDeletedAtIsNull(authIdentityId)) {
      return List.of();
    }
    return providers.findAllByAuthIdentity_IdAndDeletedAtIsNull(authIdentityId).stream()
        .map(ProviderIdentity::getProvider).sorted().toList();
  }

  @Override
  @Transactional(readOnly = true)
  public Optional<String> activeSubject(String authIdentityId, String provider) {
    if (authIdentityId == null || authIdentityId.isBlank()) {
      return Optional.empty();
    }
    return providers.findAllByAuthIdentity_IdAndDeletedAtIsNull(authIdentityId).stream()
        .filter(binding -> binding.getProvider().equals(provider)).map(ProviderIdentity::getEntityId).findFirst();
  }

  @Override
  @Transactional
  public void moveMiniAppBinding(String fromId, String toId) {
    log.debug("identity.link.move.start from={} to={}", LogSafe.id(fromId), LogSafe.id(toId));
    if (fromId == null || toId == null || fromId.equals(toId)) {
      throw refused("targetUnavailable");
    }
    // A fixed lock order keeps two concurrent links from deadlocking.
    boolean fromFirst = fromId.compareTo(toId) < 0;
    Optional<AuthIdentity> first = identities.findByIdAndDeletedAtIsNullForUpdate(fromFirst ? fromId : toId);
    Optional<AuthIdentity> second = identities.findByIdAndDeletedAtIsNullForUpdate(fromFirst ? toId : fromId);
    AuthIdentity from = fromFirst ? first.orElse(null) : second.orElse(null);
    AuthIdentity to = fromFirst ? second.orElse(null) : first.orElse(null);
    if (from == null) {
      throw refused("notAZaloOnlyIdentity");
    }
    if (to == null) {
      throw refused("targetUnavailable");
    }
    List<ProviderIdentity> fromBindings = providers.findAllByAuthIdentity_IdAndDeletedAtIsNull(fromId);
    if (fromBindings.size() != 1 || !MINI_APP.equals(fromBindings.get(0).getProvider())) {
      throw refused("notAZaloOnlyIdentity");
    }
    if (providers.findAllByAuthIdentity_IdAndDeletedAtIsNull(toId).stream()
        .anyMatch(binding -> MINI_APP.equals(binding.getProvider()))) {
      throw refused("targetHasZalo");
    }
    fromBindings.get(0).moveTo(to);
    providers.saveAndFlush(fromBindings.get(0));
    from.softDelete();
    identities.saveAndFlush(from);
    audit.info("identity.link.moved from={} to={} provider={}", LogSafe.id(fromId), LogSafe.id(toId), MINI_APP);
  }

  private static ConflictException refused(String reason) {
    log.info("identity.link.rejected status=409 reason={}", reason);
    return new ConflictException(reason);
  }
}
