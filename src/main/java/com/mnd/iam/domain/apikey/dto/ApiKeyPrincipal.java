package com.mnd.iam.domain.apikey.dto;

/**
 * What an authenticated API key is: the key id, its type, and the creator identity (for key ownership and audit only).
 * It carries no provider identity and no permission, and the creator is "key owner, not actor" (store-api SAD §11).
 */
public record ApiKeyPrincipal(String keyId, ApiKeyType type, String creatorId) {}
