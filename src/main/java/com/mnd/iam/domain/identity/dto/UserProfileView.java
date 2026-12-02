package com.mnd.iam.domain.identity.dto;

/**
 * The profile fields UserInfo may release (E03-T05). Personal data: the email and names are never rendered in a
 * string, so a log line or exception message cannot leak them (CONTEXT §1).
 */
public record UserProfileView(String id, String email, String firstName, String lastName, String avatarUrl) {

  @Override
  public String toString() {
    return "UserProfileView[id=" + id + ", personalData=[redacted]]";
  }
}
