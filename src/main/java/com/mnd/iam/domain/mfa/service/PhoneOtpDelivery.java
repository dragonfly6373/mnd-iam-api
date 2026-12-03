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
}
