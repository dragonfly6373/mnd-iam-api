package com.mnd.iam.domain.identity.dto;

/** An active account holder (source {@code AccountHolderContext}). {@code externalId} is never logged. */
public record AccountHolderContext(String accountHolderId, String providerId, String externalId) {}
