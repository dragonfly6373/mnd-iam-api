package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.common.exception.BadRequestException;
import java.util.regex.Pattern;

/**
 * Phone input to E.164 (store-api ADR-029): Vietnamese mobiles only, because Zalo is the only channel. {@code 0…},
 * {@code 84…}, {@code +84…}, and {@code 0084…} become {@code +84…}; the subscriber part starts with 3, 5, 7, 8, or 9
 * and has nine digits.
 */
final class PhoneNumbers {

  private static final Pattern VN_MOBILE = Pattern.compile("^\\+84[35789][0-9]{8}$");

  private PhoneNumbers() {}

  static String normalize(String input) {
    if (input == null || input.isBlank()) {
      throw new BadRequestException("A phone number is required");
    }
    String compact = input.trim().replaceAll("[\\s.\\-()]", "");
    String e164;
    if (compact.startsWith("+84")) {
      e164 = compact;
    } else if (compact.startsWith("0084")) {
      e164 = "+" + compact.substring(2);
    } else if (compact.startsWith("84")) {
      e164 = "+" + compact;
    } else if (compact.startsWith("0")) {
      e164 = "+84" + compact.substring(1);
    } else {
      e164 = compact;
    }
    if (!VN_MOBILE.matcher(e164).matches()) {
      throw new BadRequestException("Only Vietnamese mobile numbers can be verified");
    }
    return e164;
  }
}
