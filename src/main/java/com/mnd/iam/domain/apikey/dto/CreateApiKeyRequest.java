package com.mnd.iam.domain.apikey.dto;

/** {@code POST /keys}: a title and a type ({@code publishable} or {@code secret}). */
public record CreateApiKeyRequest(String title, String type) {}
