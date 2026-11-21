package com.mnd.iam.domain.sso.model;

import com.mnd.iam.domain.sso.dto.SigningKeyState;
import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Converter;

/** Stores {@link SigningKeyState} as its lower-case code, the values of {@code CK_signing_key_state}. */
@Converter
class SigningKeyStateConverter implements AttributeConverter<SigningKeyState, String> {

  @Override
  public String convertToDatabaseColumn(SigningKeyState state) {
    return state == null ? null : state.code();
  }

  @Override
  public SigningKeyState convertToEntityAttribute(String code) {
    return code == null ? null : SigningKeyState.fromCode(code);
  }
}
