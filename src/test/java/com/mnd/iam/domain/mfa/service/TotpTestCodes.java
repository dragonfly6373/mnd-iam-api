package com.mnd.iam.domain.mfa.service;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;

/** Test access to the package-private TOTP codec: the code a person's authenticator would show, offset in 30 s steps. */
public final class TotpTestCodes {

  private TotpTestCodes() {}

  public static String code(String secret, long offsetSteps) {
    return TotpCodec.totp(secret, OffsetDateTime.now(ZoneOffset.UTC).toEpochSecond() / 30 + offsetSteps);
  }
}
