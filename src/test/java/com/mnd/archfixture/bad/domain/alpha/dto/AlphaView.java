package com.mnd.archfixture.bad.domain.alpha.dto;

import com.mnd.archfixture.bad.domain.alpha.model.AlphaEntity;

/** Violation: a DTO that embeds an entity. */
public record AlphaView(AlphaEntity entity) {}
