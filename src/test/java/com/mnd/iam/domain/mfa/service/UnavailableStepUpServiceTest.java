package com.mnd.iam.domain.mfa.service;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.mnd.iam.common.exception.ForbiddenException;
import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.domain.mfa.dto.StepUpAction;
import com.mnd.iam.testsupport.LogCapture;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

/** E02-T02: until E04-T05 issues proofs, every step-up check is refused and logged without the proof. */
class UnavailableStepUpServiceTest {

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Test
  void refusesEveryProofAndNeverLogsIt() {
    UnavailableStepUpService service = new UnavailableStepUpService();
    assertThatThrownBy(() -> service.consume("ident_1", StepUpAction.PLATFORM_ROLE_CHANGE, "role:user", "secret-proof-123"))
        .isInstanceOf(ForbiddenException.class);
    logs.assertLogged(Severity.WARNING, UnavailableStepUpService.class.getName(),
        "mfa.stepUp.refused action=PLATFORM_ROLE_CHANGE reason=issuanceNotBuilt");
    logs.assertNotContains("secret-proof-123", "role:user");
  }
}
