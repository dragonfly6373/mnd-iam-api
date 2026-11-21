package com.mnd.archfixture.bad.common;

import com.mnd.archfixture.bad.domain.beta.service.BetaService;

/** Violation: common depends on a domain. */
public class Helper {
  BetaService service;
}
