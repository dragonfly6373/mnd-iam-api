package com.mnd.iam.domain.sso.dto;

/** What a revocation removed: authorizations (their refresh tokens included) and sign-in sessions. */
public record RevocationResult(int authorizations, int sessions) {}
