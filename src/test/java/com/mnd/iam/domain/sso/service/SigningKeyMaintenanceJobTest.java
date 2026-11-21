package com.mnd.iam.domain.sso.service;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.dao.QueryTimeoutException;

/** E03-T02 OD3-A: a failed maintenance run is contained and logged at ERROR. */
class SigningKeyMaintenanceJobTest {

  @RegisterExtension final LogCapture logs = new LogCapture();

  @Test
  void aFailedRunIsContained() {
    SigningKeyService keys = mock(SigningKeyService.class);
    when(keys.runMaintenance()).thenThrow(new QueryTimeoutException("db slow"));
    new SigningKeyMaintenanceJob(keys).run();
    verify(keys).runMaintenance();
    logs.assertLogged(Severity.ERROR, SigningKeyMaintenanceJob.class.getName(),
        "sso.signing_keys.maintenance.failed reason=QueryTimeoutException effect=retryNextRun");
  }
}
