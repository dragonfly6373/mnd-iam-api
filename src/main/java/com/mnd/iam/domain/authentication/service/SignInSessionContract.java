package com.mnd.iam.domain.authentication.service;

/** Ends the browser sign-in sessions of an identity (E03-T07). */
public interface SignInSessionContract {

  /** Ends every sign-in session of the identity; returns the number ended. */
  int endAllSessions(String authIdentityId);
}
