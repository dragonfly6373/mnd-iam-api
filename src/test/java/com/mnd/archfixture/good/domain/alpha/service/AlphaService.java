package com.mnd.archfixture.good.domain.alpha.service;

import com.mnd.archfixture.good.domain.alpha.dto.AlphaView;
import com.mnd.archfixture.good.domain.alpha.model.AlphaEntity;
import com.mnd.archfixture.good.domain.alpha.repository.AlphaRepository;

public class AlphaService {
  private final AlphaRepository repository;

  public AlphaService(AlphaRepository repository) {
    this.repository = repository;
  }

  public AlphaView get(String id) {
    AlphaEntity entity = repository.find(id);
    return new AlphaView(entity.id);
  }
}
