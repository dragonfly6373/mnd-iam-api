package com.mnd.iam.domain.mfa.service;

/**
 * Sends one code to one phone (store-api {@code PhoneOtpDelivery}). The only implementation in this repository is the
 * development sink; the Zalo ZNS adapter needs provider credentials and is a host-only follow-up. An adapter must never
 * log or persist the code.
 */
public interface PhoneOtpDelivery {

  /** Value stored in {@code auth_otp_challenge.channel}; constrained to {@code ZALO_ZNS} or {@code LOCAL_MAIL} (V015, E01-T04). */
  String channel();

  /** A short stable name of the adapter, kept in the outbox ({@code dev_sink}, {@code zalo_zns}). */
  String adapter();

  /** Sends the code; returns the provider's message id, or {@code null} when the provider has none. */
  String send(String phoneE164, String code, String challengeId) throws OtpDeliveryUnavailableException;

  /**
   * Sends the code with the identity it belongs to and, when IAM knows a VERIFIED email of that identity, that email (the
   * notification adapter, ADR-009, uses both). The default ignores them, so the other adapters behave as before.
   */
  default String send(String phoneE164, String code, String challengeId, String authIdentityId, String verifiedEmail)
      throws OtpDeliveryUnavailableException {
    return send(phoneE164, code, challengeId);
  }

  /**
   * Whether the five-argument {@code send} uses the identity's verified email (the notification adapter does, for its
   * fallback). Only then does IAM read that address; the default is {@code false}.
   */
  default boolean usesVerifiedEmail() {
    return false;
  }
}
