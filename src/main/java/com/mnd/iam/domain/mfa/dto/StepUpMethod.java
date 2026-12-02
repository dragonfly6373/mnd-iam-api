package com.mnd.iam.domain.mfa.dto;

/** How a step-up proof was earned; pinned by {@code CK_auth_step_up_proof_method}. */
public enum StepUpMethod {
  PHONE_OTP,
  TOTP
}
