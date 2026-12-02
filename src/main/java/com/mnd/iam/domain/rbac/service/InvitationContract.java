package com.mnd.iam.domain.rbac.service;

import com.mnd.iam.domain.rbac.dto.InviteAcceptance;
import com.mnd.iam.domain.rbac.dto.InviteIssued;
import com.mnd.iam.domain.rbac.dto.InviteRequest;
import com.mnd.iam.domain.rbac.dto.InviteeSignIn;

/** Staff invitations (E02-T04; store-api ADR-039 with the acceptance moved into the authorization flow, ADR-004). */
public interface InvitationContract {

  /**
   * Issues an invitation for store roles of one store. The actor needs {@code store.roles.grant} there and every
   * permission of the invited roles ({@code 403}); roles must exist and belong to one store ({@code 400}); an active
   * staff profile or a pending invitation for the email is {@code 409}; an expired or consumed invitation for the email
   * is replaced. The raw token is in the result once.
   */
  InviteIssued issue(String actorAuthIdentityId, InviteRequest request);

  /**
   * Accepts an invitation during the federated sign-in, in one transaction under the invite row lock: finds or creates
   * the identity of {@code signIn} (a new one only through this valid invitation), creates the staff profile, grants
   * the invited roles, and consumes the invitation. Any refusal leaves nothing behind.
   *
   * @throws InviteRefusedException with the reason
   */
  InviteAcceptance acceptDuringSignIn(InviteeSignIn signIn, String rawToken);
}
