package com.mnd.iam.domain.mfa.service;

/**
 * Sends one verification code to one email address (ADR-007; store-api SAD §9). The SMTP adapter is active only when its
 * settings are present; the development sink is refused with {@code prod}. An adapter must never log the code or the
 * unmasked address.
 */
public interface EmailDelivery {

  /** A short name for the delivery ledger and logs, for example {@code smtp}. */
  String adapter();

  /**
   * @throws OtpDeliveryUnavailableException when the message could not be handed to the provider
   */
  void send(String emailAddress, String code, String verificationId) throws OtpDeliveryUnavailableException;

  /** Same as above with the identity id the notification adapter (ADR-009) needs; the default ignores it. */
  default void send(String emailAddress, String code, String verificationId, String authIdentityId)
      throws OtpDeliveryUnavailableException {
    send(emailAddress, code, verificationId);
  }
}
