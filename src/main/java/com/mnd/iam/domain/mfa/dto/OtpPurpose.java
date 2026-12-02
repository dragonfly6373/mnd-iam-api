package com.mnd.iam.domain.mfa.dto;

/** Why a one-time code is issued (store-api ADR-029; the values are stored as text and constrained in V003). */
public enum OtpPurpose {
  PHONE_VERIFICATION,
  NEW_DEVICE_LOGIN,
  STEP_UP
}
