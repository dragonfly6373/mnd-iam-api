package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.common.exception.BadRequestException;
import com.mnd.iam.common.exception.ConflictException;
import com.mnd.iam.common.logging.AuditLoggers;
import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.dto.IdentityProvenance;
import com.mnd.iam.domain.identity.dto.ProvisionedIdentity;
import com.mnd.iam.domain.identity.dto.VerifiedIdentity;
import com.mnd.iam.domain.identity.service.IdentityResolutionContract;
import com.mnd.iam.domain.identity.service.UserProfileContract;
import com.mnd.iam.domain.rbac.dto.InviteAcceptance;
import com.mnd.iam.domain.rbac.dto.InviteIssued;
import com.mnd.iam.domain.rbac.dto.InviteRequest;
import com.mnd.iam.domain.rbac.dto.InviteeSignIn;
import com.mnd.iam.domain.rbac.dto.StorePermission;
import com.mnd.iam.domain.rbac.model.Invite;
import com.mnd.iam.domain.rbac.model.InviteRbacRole;
import com.mnd.iam.domain.rbac.model.StoreRole;
import com.mnd.iam.domain.rbac.model.StoreRolePermission;
import com.mnd.iam.domain.rbac.model.UserRbacRole;
import com.mnd.iam.domain.rbac.model.UserRbacRoleId;
import com.mnd.iam.domain.rbac.repository.InviteRbacRoleRepository;
import com.mnd.iam.domain.rbac.repository.InviteRepository;
import com.mnd.iam.domain.rbac.repository.StoreRolePermissionRepository;
import com.mnd.iam.domain.rbac.repository.StoreRoleRepository;
import com.mnd.iam.domain.rbac.repository.UserRbacRoleRepository;
import com.mnd.iam.domain.rbac.service.InviteRefusedException.Reason;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * {@link InvitationContract}. The token is 256 random bits, URL-safe; only its SHA-256 digest is stored. Acceptance
 * locks the invite row, so one invitation is accepted once however many sign-ins race.
 *
 * <p>Logging: {@code NOTICE} on {@code audit.rbac.invite} for {@code invite.issued} and {@code invite.accepted}
 * (opaque ids only, never email, token, or subject); {@code INFO} for an ordinary refusal (expired, revoked, used,
 * unverified email, roles gone); {@code WARNING} for an unknown token or an email mismatch (rejected
 * security-relevant input).
 */
@Service
class InvitationService implements InvitationContract {

  private static final Logger log = LoggerFactory.getLogger(InvitationService.class);
  private static final Logger audit = AuditLoggers.get("rbac", "invite");
  private static final Pattern EMAIL = Pattern.compile("[^@\\s]+@[^@\\s]+\\.[^@\\s]+");
  private static final int MAX_ROLES = 50;

  private final InviteRepository invites;
  private final InviteRbacRoleRepository inviteRoles;
  private final StoreRoleRepository roles;
  private final StoreRolePermissionRepository permissions;
  private final UserRbacRoleRepository assignments;
  private final StorePermissionResolver resolver;
  private final UserProfileContract profiles;
  private final IdentityResolutionContract identities;
  private final SecureRandom random = new SecureRandom();

  InvitationService(InviteRepository invites, InviteRbacRoleRepository inviteRoles, StoreRoleRepository roles,
      StoreRolePermissionRepository permissions, UserRbacRoleRepository assignments, StorePermissionResolver resolver,
      UserProfileContract profiles, IdentityResolutionContract identities) {
    this.invites = invites;
    this.inviteRoles = inviteRoles;
    this.roles = roles;
    this.permissions = permissions;
    this.assignments = assignments;
    this.resolver = resolver;
    this.profiles = profiles;
    this.identities = identities;
  }

  @Override
  @Transactional
  public InviteIssued issue(String actorAuthIdentityId, InviteRequest request) {
    log.debug("rbac.invite.issue.start actor={}", LogSafe.id(actorAuthIdentityId));
    if (request == null) {
      throw badRequest("missingBody", "A request body is required");
    }
    OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
    if (request.email() == null || !EMAIL.matcher(request.email().trim()).matches() || request.email().length() > 320) {
      throw badRequest("invalidEmail", "email: must be a valid email address");
    }
    if (request.expiresAt() == null || !request.expiresAt().isAfter(now)) {
      throw badRequest("expiryNotInFuture", "expiresAt: must be in the future");
    }
    Set<String> roleIds = normalizedRoleIds(request.roleIds());
    List<StoreRole> invited = roles.findAllByIdInAndDeletedAtIsNull(roleIds);
    if (invited.size() != roleIds.size()) {
      throw badRequest("roleMissing", "Every invitation role must be an existing store role");
    }
    Set<String> stores = new LinkedHashSet<>();
    invited.forEach(role -> stores.add(role.getStoreId()));
    if (stores.size() != 1) {
      throw badRequest("severalStores", "All invitation roles must belong to one store");
    }
    String storeId = stores.iterator().next();
    // 403 before anything about the email is looked at.
    Set<StorePermission> held = resolver.requireAny(actorAuthIdentityId, storeId, StorePermission.STORE_ROLES_GRANT);
    StoreRoleService.requireSubset(permissionsOf(invited), held, "Only roles whose permissions the caller holds can be granted");

    String email = request.email().trim().toLowerCase(Locale.ROOT);
    if (profiles.isEmailInUse(email)) {
      throw conflict();
    }
    Optional<Invite> existing = invites.findActiveByEmailIgnoreCase(email);
    if (existing.isPresent()) {
      Invite old = existing.get();
      if (!old.isAccepted() && old.getExpiresAt().isAfter(now)) {
        throw conflict();
      }
      old.setDeletedAt(now);
      invites.saveAndFlush(old);
      deactivatePendingRoles(old.getId(), now);
    }

    String rawToken = newToken();
    Invite invite = new Invite(UUID.randomUUID().toString(), email, digest(rawToken),
        request.expiresAt().withOffsetSameInstant(ZoneOffset.UTC));
    invites.saveAndFlush(invite);
    for (String roleId : roleIds) {
      inviteRoles.save(new InviteRbacRole(invite.getId(), roleId, UUID.randomUUID().toString()));
    }
    audit.info("invite.issued invite={} store={} roles={} expiresAt={} actor={}", invite.getId(), LogSafe.id(storeId),
        List.copyOf(roleIds), invite.getExpiresAt(), LogSafe.id(actorAuthIdentityId));
    return new InviteIssued(invite.getId(), rawToken, invite.getExpiresAt());
  }

  @Override
  @Transactional
  public InviteAcceptance acceptDuringSignIn(InviteeSignIn signIn, String rawToken) {
    log.debug("rbac.invite.accept.start provider={}", LogSafe.id(signIn.provider()));
    if (rawToken == null || rawToken.isBlank() || rawToken.length() > 256) {
      throw refuse(Reason.UNKNOWN, null);
    }
    Invite invite = invites.findByTokenForUpdate(digest(rawToken.trim())).orElseThrow(() -> refuse(Reason.UNKNOWN, null));
    OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
    if (invite.isAccepted()) {
      throw refuse(Reason.ALREADY_USED, invite);
    }
    if (invite.getDeletedAt() != null) {
      throw refuse(Reason.REVOKED, invite);
    }
    if (!invite.getExpiresAt().isAfter(now)) {
      throw refuse(Reason.EXPIRED, invite);
    }
    if (!signIn.emailVerified() || signIn.email() == null || signIn.email().isBlank()) {
      throw refuse(Reason.EMAIL_UNVERIFIED, invite);
    }
    if (!invite.getEmail().equalsIgnoreCase(signIn.email().trim())) {
      throw refuse(Reason.EMAIL_MISMATCH, invite);
    }
    Set<String> roleIds = new LinkedHashSet<>();
    inviteRoles.findAllById_InviteIdAndDeletedAtIsNull(invite.getId()).forEach(row -> roleIds.add(row.getId().getRbacRoleId()));
    if (roleIds.isEmpty()) {
      throw refuse(Reason.ROLES_GONE, invite);
    }
    List<StoreRole> current = roles.findAllByIdInAndDeletedAtIsNull(roleIds);
    if (current.size() != roleIds.size() || current.stream().map(StoreRole::getStoreId).distinct().count() != 1) {
      throw refuse(Reason.ROLES_GONE, invite);
    }

    boolean created = false;
    String identityId;
    Optional<VerifiedIdentity> existing = identities.resolveVerifiedIdentity(signIn.provider(), signIn.subject());
    if (existing.isPresent()) {
      identityId = existing.get().authIdentityId();
    } else {
      try {
        ProvisionedIdentity provisioned = identities.provisionFederatedIdentity(signIn.provider(), signIn.subject(),
            IdentityProvenance.invite(invite.getId(), signIn.issuer()));
        identityId = provisioned.authIdentityId();
        created = provisioned.created();
      } catch (ConflictException conflict) {
        boolean deactivated = conflict.getMessage() != null && conflict.getMessage().contains("deactivated");
        throw refuse(deactivated ? Reason.IDENTITY_DEACTIVATED : Reason.CONFLICT, invite);
      }
    }
    try {
      // Profile names come from the upstream claims only for an identity this invitation created (store-api ADR-039 OD4).
      profiles.createStaffProfile(identityId, invite.getEmail(), created ? signIn.givenName() : null,
          created ? signIn.familyName() : null);
    } catch (ConflictException conflict) {
      throw refuse(Reason.CONFLICT, invite);
    }

    List<String> granted = new ArrayList<>();
    Set<String> held = new LinkedHashSet<>();
    assignments.findAllById_UserIdAndDeletedAtIsNull(identityId).forEach(row -> held.add(row.getId().getRbacRoleId()));
    for (String roleId : roleIds) {
      if (held.add(roleId)) {
        granted.add(roleId);
        UserRbacRole grant = assignments.findById(new UserRbacRoleId(identityId, roleId)).map(row -> {
          row.setDeletedAt(null);
          return row;
        }).orElseGet(() -> new UserRbacRole(identityId, roleId, UUID.randomUUID().toString()));
        assignments.save(grant);
      }
    }
    deactivatePendingRoles(invite.getId(), now);
    invite.markAccepted();
    invite.setDeletedAt(now);
    invites.saveAndFlush(invite);
    audit.info("invite.accepted invite={} identity={} identityCreated={} grantedRoles={} alreadyHeld={}", invite.getId(),
        identityId, created, granted, roleIds.size() - granted.size());
    return new InviteAcceptance(identityId, List.copyOf(roleIds), created);
  }

  private Set<StorePermission> permissionsOf(List<StoreRole> invited) {
    Set<StorePermission> result = EnumSet.noneOf(StorePermission.class);
    for (StoreRolePermission row : permissions.findAllById_StoreRoleIdInAndDeletedAtIsNull(
        invited.stream().map(StoreRole::getId).toList())) {
      StorePermission.fromCode(row.getId().getPermission()).ifPresent(result::add);
    }
    return result;
  }

  private void deactivatePendingRoles(String inviteId, OffsetDateTime now) {
    List<InviteRbacRole> pending = inviteRoles.findAllById_InviteIdAndDeletedAtIsNull(inviteId);
    pending.forEach(row -> row.setDeletedAt(now));
    inviteRoles.saveAll(pending);
  }

  private Set<String> normalizedRoleIds(List<String> roleIds) {
    if (roleIds == null || roleIds.isEmpty() || roleIds.size() > MAX_ROLES) {
      throw badRequest("invalidRoles", "roleIds: between 1 and " + MAX_ROLES + " role ids are required");
    }
    Set<String> unique = new LinkedHashSet<>();
    for (String roleId : roleIds) {
      String normalized = roleId == null ? "" : roleId.trim();
      if (normalized.isEmpty() || normalized.length() > 255 || !unique.add(normalized)) {
        throw badRequest("invalidRoles", "roleIds: must be unique, non-blank opaque identifiers");
      }
    }
    return unique;
  }

  private InviteRefusedException refuse(Reason reason, Invite invite) {
    String id = invite == null ? "-" : invite.getId();
    if (reason == Reason.UNKNOWN || reason == Reason.EMAIL_MISMATCH) {
      log.warn("invite.accept.rejected reason={} invite={}", reason.code(), id);
    } else {
      log.info("invite.accept.rejected reason={} invite={}", reason.code(), id);
    }
    return new InviteRefusedException(reason);
  }

  private static BadRequestException badRequest(String reason, String message) {
    log.info("invite.rejected status=400 reason={}", reason);
    return new BadRequestException(message);
  }

  private static ConflictException conflict() {
    log.info("invite.rejected status=409 reason=alreadyInvitedOrRegistered");
    return new ConflictException("An active user or invitation already exists for this email");
  }

  private String newToken() {
    byte[] bytes = new byte[32];
    random.nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private static String digest(String token) {
    try {
      byte[] hash = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
      return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is unavailable", e);
    }
  }
}
