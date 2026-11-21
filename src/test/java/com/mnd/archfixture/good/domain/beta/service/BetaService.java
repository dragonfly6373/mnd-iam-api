package com.mnd.archfixture.good.domain.beta.service;

import com.mnd.archfixture.good.domain.alpha.dto.AlphaView;
import com.mnd.archfixture.good.domain.alpha.service.AlphaService;

public class BetaService {
  private final AlphaService alpha;

  public BetaService(AlphaService alpha) {
    this.alpha = alpha;
  }

  public AlphaView viaContract() {
    return alpha.get("a");
  }
}
