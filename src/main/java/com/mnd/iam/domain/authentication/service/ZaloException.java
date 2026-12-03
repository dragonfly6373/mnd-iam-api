package com.mnd.iam.domain.authentication.service;

/** A Zalo verification that did not succeed. The message never carries a token or a Zalo user id. */
public class ZaloException extends RuntimeException {

  /** What went wrong: Zalo said no, or Zalo could not be asked. */
  public enum Kind {
    REFUSED, UNAVAILABLE
  }

  private final Kind kind;

  public ZaloException(Kind kind, String message) {
    super(message);
    this.kind = kind;
  }

  public ZaloException(Kind kind, String message, Throwable cause) {
    super(message, cause);
    this.kind = kind;
  }

  public Kind kind() {
    return kind;
  }
}
