package com.mnd.iam.domain.sso.service;

/** The requested active store is malformed or not one of the identity's stores (maps to {@code invalid_request}). */
public class InvalidActiveStoreException extends RuntimeException {

  public InvalidActiveStoreException(String message) {
    super(message);
  }
}
