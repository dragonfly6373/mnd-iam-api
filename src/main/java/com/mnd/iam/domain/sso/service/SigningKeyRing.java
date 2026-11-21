package com.mnd.iam.domain.sso.service;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;

/**
 * The keys chain 1 publishes and signs with (E03-T02, F33, F34). Kept apart because the module's
 * encoder refuses to sign when several RS256 keys match.
 */
public interface SigningKeyRing {

  /** Public JWKs of every next, active, and unexpired retired key; never a private member. */
  JWKSet publishedKeys();

  /**
   * The active key with its private part, for signing only.
   *
   * @throws SigningKeyUnavailableException when no usable active key exists; an {@code ALERT}
   *     is logged at most once per alert interval and reason
   */
  RSAKey activeKey();
}
