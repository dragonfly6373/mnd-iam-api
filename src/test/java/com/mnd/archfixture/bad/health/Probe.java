package com.mnd.archfixture.bad.health;

import com.mnd.archfixture.bad.domain.beta.service.BetaService;

/** Violation: health depends on a domain service. */
public class Probe {
  BetaService service;
}
