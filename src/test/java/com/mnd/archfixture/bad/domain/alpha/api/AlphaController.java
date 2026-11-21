package com.mnd.archfixture.bad.domain.alpha.api;

import com.mnd.archfixture.bad.domain.alpha.model.AlphaEntity;
import com.mnd.archfixture.bad.domain.alpha.repository.AlphaRepository;
import java.util.List;

/** Violations: uses a repository and returns entities (also inside a generic type). */
public class AlphaController {
  private final AlphaRepository repository;

  public AlphaController(AlphaRepository repository) {
    this.repository = repository;
  }

  public List<AlphaEntity> list() {
    return List.of(repository.find("a"));
  }
}
