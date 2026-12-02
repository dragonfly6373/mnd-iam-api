package com.mnd.iam.domain.sso.dto;

/**
 * A machine client's id and its plaintext secret, returned once at registration or rotation. The secret is stored
 * only as a bcrypt digest and can never be read again; this record never renders it in a string.
 */
public record MachineClientCredentials(String clientId, String clientSecret) {

  @Override
  public String toString() {
    return "MachineClientCredentials[clientId=" + clientId + ", clientSecret=[redacted]]";
  }
}
