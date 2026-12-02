package com.mnd.iam.domain.mfa.service;

/** The adapter could not deliver (provider down, rejected, or timed out). Carries no code or phone number. */
public class OtpDeliveryUnavailableException extends Exception {

  public OtpDeliveryUnavailableException(String message) {
    super(message);
  }

  public OtpDeliveryUnavailableException(String message, Throwable cause) {
    super(message, cause);
  }
}
