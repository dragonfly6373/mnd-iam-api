package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.BadRequestException;
import org.junit.jupiter.api.Test;

/** E04-T03: Vietnamese mobile normalization (store-api ADR-029). */
class PhoneNumbersTest {

  @Test
  void everyDocumentedFormBecomesE164() {
    for (String input : new String[] {"0912345678", "84912345678", "+84912345678", "0084912345678", " 091 234-5678 "}) {
      assertThat(PhoneNumbers.normalize(input)).as(input).isEqualTo("+84912345678");
    }
    for (String prefix : new String[] {"3", "5", "7", "8", "9"}) {
      assertThat(PhoneNumbers.normalize("0" + prefix + "12345678")).isEqualTo("+84" + prefix + "12345678");
    }
  }

  @Test
  void otherNumbersAreRefused() {
    for (String input : new String[] {null, "", "  ", "0212345678", "012345678", "091234567", "09123456789", "+14155550100",
        "abc", "0912345678x"}) {
      assertThatThrownBy(() -> PhoneNumbers.normalize(input)).as(String.valueOf(input)).isInstanceOf(BadRequestException.class);
    }
  }
}
