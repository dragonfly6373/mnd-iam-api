package com.mnd.archfixture.bad.domain.beta.service;

import com.mnd.archfixture.bad.domain.alpha.model.AlphaEntity;
import com.mnd.archfixture.bad.domain.alpha.repository.AlphaRepository;

/** Violation: uses another domain's repository and model. */
public class BetaService {
  private final AlphaRepository foreign;

  public BetaService(AlphaRepository foreign) {
    this.foreign = foreign;
  }

  public String id() {
    AlphaEntity entity = foreign.find("a");
    return entity.id;
  }
}
