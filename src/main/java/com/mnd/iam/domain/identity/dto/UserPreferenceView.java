package com.mnd.iam.domain.identity.dto;

import java.time.OffsetDateTime;

/** One active preference; {@code value} is a JSON document. */
public record UserPreferenceView(String key, String value, OffsetDateTime updatedAt) {}
