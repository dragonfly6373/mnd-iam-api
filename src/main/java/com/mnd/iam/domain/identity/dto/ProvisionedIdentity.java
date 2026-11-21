package com.mnd.iam.domain.identity.dto;

/** The result of provisioning: the identity and whether this call created it. */
public record ProvisionedIdentity(
    String authIdentityId, String providerIdentityId, String provider, boolean created) {}
