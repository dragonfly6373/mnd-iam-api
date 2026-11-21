package com.mnd.archfixture.bad.domain.alpha.repository;

import com.mnd.archfixture.bad.domain.alpha.model.AlphaEntity;

public interface AlphaRepository {
  AlphaEntity find(String id);
}
