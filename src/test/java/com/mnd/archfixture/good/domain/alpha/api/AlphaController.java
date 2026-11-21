package com.mnd.archfixture.good.domain.alpha.api;

import com.mnd.archfixture.good.domain.alpha.dto.AlphaView;
import com.mnd.archfixture.good.domain.alpha.service.AlphaService;
import java.util.List;

public class AlphaController {
  private final AlphaService service;

  public AlphaController(AlphaService service) {
    this.service = service;
  }

  public List<AlphaView> list() {
    return List.of(service.get("a"));
  }
}
