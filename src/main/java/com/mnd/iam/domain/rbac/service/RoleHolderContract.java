package com.mnd.iam.domain.rbac.service;

/** Whether an identity holds any role (store or platform); used where holding one blocks an action (E04-T07). */
public interface RoleHolderContract {

  /** True when the identity has at least one active role assignment. */
  boolean holdsAnyRole(String authIdentityId);
}
