package com.mnd.iam.domain.authentication.config;

import java.security.KeyPair;
import java.util.Base64;

/** Test helper: a P-256 key generated per run and its PKCS#8 PEM. */
public final class AppleKeys {

  private AppleKeys() {}

  public static KeyPair generate() {
    try {
      return AppleClientSecretTest.ec("secp256r1");
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  public static String pem(KeyPair pair) {
    return "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(
        pair.getPrivate().getEncoded()) + "\n-----END PRIVATE KEY-----";
  }
}
