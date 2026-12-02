package com.mnd.iam.domain.mfa.dto;

import java.util.List;

/** A fresh set of recovery codes, shown once; {@code toString} redacts them. */
public record RecoveryCodes(String factorId, List<String> codes) {

  public RecoveryCodes {
    codes = List.copyOf(codes);
  }

  @Override
  public String toString() {
    return "RecoveryCodes[factorId=" + factorId + ", codes=[redacted:" + codes.size() + "]]";
  }
}
