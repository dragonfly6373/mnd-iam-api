package com.mnd.iam.domain.mfa.service;

/** Phone OTP through mnd-notification-api (ADR-009), template {@code otp.phone}; exists only with the switch ON. */
final class NotificationPhoneOtpDelivery implements PhoneOtpDelivery {

  private final NotificationApiClient client;

  NotificationPhoneOtpDelivery(NotificationApiClient client) {
    this.client = client;
  }

  @Override
  public String channel() {
    return "ZALO_ZNS";
  }

  @Override
  public String adapter() {
    return "notification_api";
  }

  @Override
  public boolean usesVerifiedEmail() {
    return true;
  }

  @Override
  public String send(String phoneE164, String code, String challengeId) throws OtpDeliveryUnavailableException {
    throw new OtpDeliveryUnavailableException("an identity id is required");
  }

  @Override
  public String send(String phoneE164, String code, String challengeId, String authIdentityId, String verifiedEmail)
      throws OtpDeliveryUnavailableException {
    return client.send(new NotificationApiClient.Message("otp:" + challengeId, "otp.phone", authIdentityId, phoneE164,
        verifiedEmail, code, Long.toString(OtpChallengeService.CODE_TTL.toMinutes()), "otp_challenge", challengeId));
  }
}
