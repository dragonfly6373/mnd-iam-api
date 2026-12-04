package com.mnd.iam.domain.mfa.service;

/** Email verification code through mnd-notification-api (ADR-009), template {@code otp.email}; exists only with the switch ON. */
final class NotificationEmailDelivery implements EmailDelivery {

  private final NotificationApiClient client;
  private final long ttlMinutes;

  NotificationEmailDelivery(NotificationApiClient client, long ttlMinutes) {
    this.client = client;
    this.ttlMinutes = ttlMinutes;
  }

  @Override
  public String adapter() {
    return "notification_api";
  }

  @Override
  public void send(String emailAddress, String code, String verificationId) throws OtpDeliveryUnavailableException {
    throw new OtpDeliveryUnavailableException("an identity id is required");
  }

  @Override
  public void send(String emailAddress, String code, String verificationId, String authIdentityId)
      throws OtpDeliveryUnavailableException {
    client.send(new NotificationApiClient.Message("otp-email:" + verificationId, "otp.email", authIdentityId, null,
        emailAddress, code, Long.toString(ttlMinutes), "email_verification", verificationId));
  }
}
