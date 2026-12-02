package com.mnd.iam.domain.rbac.dto;

/** Body of a platform-role assignment: the identity that receives the role. */
public record PlatformAssignmentRequest(String userId) {}
