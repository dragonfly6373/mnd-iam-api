package com.mnd.iam.domain.authentication.dto;

/** An upstream provider offered on the sign-in page: its registration id and display name. */
public record SignInProvider(String id, String name) {}
