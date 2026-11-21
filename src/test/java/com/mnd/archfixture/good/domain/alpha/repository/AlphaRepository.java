package com.mnd.archfixture.good.domain.alpha.repository;

import com.mnd.archfixture.good.domain.alpha.model.AlphaEntity;

public interface AlphaRepository {
  AlphaEntity find(String id);
}
