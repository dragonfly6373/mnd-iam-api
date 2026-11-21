package com.mnd.iam.domain.sso.service;

import com.mnd.iam.domain.sso.dto.SigningKeyView;
import java.util.List;

/**
 * Operator operations on token signing keys (E03-T02 OD6-A). No HTTP route yet: E03-T08 adds one
 * under a platform permission. Every change is audited at {@code NOTICE} on
 * {@code audit.sso.signing_key} with the key id, the actor id, and the reason only. No method
 * returns key material.
 */
public interface SigningKeyContract {

  /** The keys JWKS publishes now: next, active, and retired keys that have not expired. */
  List<SigningKeyView> listPublished();

  /**
   * Starts a rotation. Without {@code immediate}, a next key is published now (or the existing one
   * kept) and promoted once it has been published for the publish-ahead period. With
   * {@code immediate}, the next key (or a new one) signs from now on and the current key retires.
   *
   * @return the key that signs, or will sign, after the rotation
   */
  SigningKeyView rotateNow(String actorId, String reason, boolean immediate);

  /**
   * Withdraws a key from JWKS at once and deletes its private key. Revoking the active key promotes
   * the next key or generates one, and tokens it signed stop verifying ({@code ALERT}).
   *
   * @throws com.mnd.iam.common.exception.ResourceNotFoundException when no key has this id
   */
  SigningKeyView revoke(String kid, String actorId, String reason);
}
