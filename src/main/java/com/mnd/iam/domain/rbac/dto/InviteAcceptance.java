package com.mnd.iam.domain.rbac.dto;

import java.util.List;

/** The outcome of an accepted invitation: the identity, the invited role ids, and whether the identity was created by it. */
public record InviteAcceptance(String authIdentityId, List<String> roleIds, boolean identityCreated) {}
