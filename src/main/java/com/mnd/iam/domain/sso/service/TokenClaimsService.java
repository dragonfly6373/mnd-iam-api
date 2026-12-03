package com.mnd.iam.domain.sso.service;

import com.mnd.iam.common.logging.LogSafe;
import com.mnd.iam.domain.identity.service.AccountHolderLookupContract;
import com.mnd.iam.domain.mfa.service.MfaStatusContract;
import com.mnd.iam.domain.rbac.dto.ResolvedPermissions;
import com.mnd.iam.domain.rbac.service.PermissionResolutionContract;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * {@link TokenClaimsContract}: resolves the permissions again at every issuance (so a refresh picks up a revoked
 * grant within one access-token lifetime) and shapes them as the claims of contract version
 * {@value TokenClaimsContract#CLAIMS_VERSION}. Lists are plain {@link ArrayList}s of strings: the authorization store's JSON
 * allow-list refuses other types (E03-T04 F41).
 */
@Service
class TokenClaimsService implements TokenClaimsContract {

  private static final Logger log = LoggerFactory.getLogger(TokenClaimsService.class);

  
  /** Store ids are text; this bound keeps a hostile parameter out of logs and lookups. */
  static final Pattern STORE_ID = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");

  private final PermissionResolutionContract permissions;
  private final MfaStatusContract mfa;

  private final AccountHolderLookupContract accountHolders;

  TokenClaimsService(PermissionResolutionContract permissions, MfaStatusContract mfa,
      AccountHolderLookupContract accountHolders) {
    this.accountHolders = accountHolders;
    this.permissions = permissions;
    this.mfa = mfa;
  }

  @Override
  public Map<String, Object> accessTokenClaims(String authIdentityId, String requestedStoreId, boolean mfaSession) {
    log.debug("sso.claims.build.start identity={}", LogSafe.id(authIdentityId));
    if (requestedStoreId != null && !STORE_ID.matcher(requestedStoreId).matches()) {
      log.info("sso.claims.rejected reason=malformedStoreId");
      throw new InvalidActiveStoreException("store_id: malformed");
    }
    ResolvedPermissions resolved = permissions.resolve(authIdentityId);
    String active = activeStore(authIdentityId, requestedStoreId, resolved);

    Map<String, Object> claims = new LinkedHashMap<>();
    claims.put("claims_version", TokenClaimsContract.CLAIMS_VERSION);
    claims.put("amr", new ArrayList<>(mfaSession ? List.of("fed", "otp") : List.of("fed")));
    claims.put("acr", mfaSession ? TokenClaimsContract.ACR_MFA : TokenClaimsContract.ACR_FEDERATED);
    claims.put("mfa_enabled", mfa.hasEnabledFactor(authIdentityId));
    // Platform codes need an MFA session, not only an enabled factor (ADR-004 D4).
    claims.put("platform_permissions", mfaSession ? new ArrayList<>(resolved.platformPermissions()) : new ArrayList<String>());
    // Additive claim (user decision 2026-12-03, Q23 = A): opaque ids only, a plain ArrayList of strings.
    claims.put("account_holder", new ArrayList<>(accountHolders.activeAccountHolderIds(authIdentityId)));
    if (active != null) {
      claims.put("store_id", active);
      claims.put("store_permissions", new ArrayList<>(resolved.inStore(active)));
    }
    log.info("sso.claims.built identity={} platform={} activeStore={} storePermissions={}", LogSafe.id(authIdentityId),
        resolved.platformPermissions().size(), active != null, active == null ? 0 : resolved.inStore(active).size());
    return claims;
  }

  private String activeStore(String authIdentityId, String requested, ResolvedPermissions resolved) {
    if (requested != null) {
      if (resolved.inStore(requested).isEmpty()) {
        // A person asking for a store it does not belong to is a rejected security-relevant input (CONTEXT §1).
        log.warn("sso.claims.store_refused identity={} reason=notAMember", LogSafe.id(authIdentityId));
        throw new InvalidActiveStoreException("store_id: not a store of the signed-in identity");
      }
      return requested;
    }
    return resolved.storePermissions().size() == 1 ? resolved.storePermissions().keySet().iterator().next() : null;
  }
}
