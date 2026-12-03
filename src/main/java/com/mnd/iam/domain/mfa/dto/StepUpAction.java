package com.mnd.iam.domain.mfa.dto;

/**
 * The catalog of mutations that need a step-up proof (store-api ADR-029 §2.6). Values are append-only;
 * the baseline CHECK {@code CK_auth_step_up_proof_action} pins them, so a new value needs a forward migration.
 */
public enum StepUpAction {
  /** Replacing the verified account phone. Target: the new phone in E.164. */
  ACCOUNT_PHONE_CHANGE,
  /** Store settings writes by a human session. Target: the store id. */
  STORE_SETTINGS_CHANGE,
  /** Reserved until a saved payment-method edit feature exists. */
  PAYMENT_METHOD_CHANGE,
  /** Granting or revoking a platform role. Target: {@code roleId:userId}. */
  PLATFORM_ROLE_CHANGE,
  /** A refund by a human session. Target: the payment id. */
  PAYMENT_REFUND,
  /** Linking a Zalo-only identity to the existing owner of its phone (store-api ADR-049 D4). Target: the id of the identity linked to. */
  IDENTITY_LINK
}
