package com.mnd.iam.health;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.mnd.iam.common.logging.Severity;
import com.mnd.iam.testsupport.LogCapture;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.springframework.boot.availability.ApplicationAvailability;
import org.springframework.boot.availability.LivenessState;
import org.springframework.boot.availability.ReadinessState;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

class HealthControllerTest {

  private static final String LOGGER = HealthController.class.getName();

  @RegisterExtension final LogCapture logs = new LogCapture();

  private final ApplicationAvailability availability = mock(ApplicationAvailability.class);
  private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
  private MockMvc mvc;

  @BeforeEach
  void setUp() {
    when(availability.getLivenessState()).thenReturn(LivenessState.CORRECT);
    when(availability.getReadinessState()).thenReturn(ReadinessState.ACCEPTING_TRAFFIC);
    mvc = MockMvcBuilders.standaloneSetup(new HealthController(availability, jdbc)).build();
  }

  @Test
  void healthAndLivenessAnswerOk() throws Exception {
    mvc.perform(get("/health")).andExpect(status().isOk()).andExpect(content().string("ok"));
    mvc.perform(get("/health/liveness")).andExpect(status().isOk()).andExpect(content().string("ok"));
    logs.assertLogged(Severity.DEBUG, LOGGER, "health.requested");
  }

  @Test
  void readinessIsReadyWhenTheDatabaseAnswers() throws Exception {
    mvc.perform(get("/health/readiness")).andExpect(status().isOk()).andExpect(content().string("ready"));
    logs.assertLogged(Severity.DEBUG, LOGGER, "health.readiness.ok");
    logs.assertNothingAtOrAbove(Severity.WARNING, LOGGER);
  }

  @Test
  void readinessFailsWithWarningWhenTheDatabaseIsDown() throws Exception {
    doThrow(new DataAccessResourceFailureException("connection refused to db-host:5432"))
        .when(jdbc).execute(anyString());
    mvc.perform(get("/health/readiness"))
        .andExpect(status().isServiceUnavailable())
        .andExpect(content().string("not ready"));
    logs.assertLogged(Severity.WARNING, LOGGER, "health.readiness.database_unavailable");
    logs.assertNotContains("db-host");
  }

  @Test
  void readinessIsNotReadyWhileRefusingTraffic() throws Exception {
    when(availability.getReadinessState()).thenReturn(ReadinessState.REFUSING_TRAFFIC);
    mvc.perform(get("/health/readiness")).andExpect(status().isServiceUnavailable());
    logs.assertLogged(Severity.INFO, LOGGER, "health.readiness.not_ready");
  }

  @Test
  void livenessFailsWithErrorWhenBroken() throws Exception {
    when(availability.getLivenessState()).thenReturn(LivenessState.BROKEN);
    mvc.perform(get("/health/liveness"))
        .andExpect(status().isServiceUnavailable())
        .andExpect(content().string("unhealthy"));
    logs.assertLogged(Severity.ERROR, LOGGER, "health.liveness.broken");
  }
}
