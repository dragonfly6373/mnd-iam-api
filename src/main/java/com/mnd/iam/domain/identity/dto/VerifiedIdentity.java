package com.mnd.iam.domain.identity.dto;

/** An active provider identity and its active auth identity (source {@code ProviderIdentityResolutionResponse}). */
public record VerifiedIdentity(String providerIdentityId, String authIdentityId, String provider) {}
