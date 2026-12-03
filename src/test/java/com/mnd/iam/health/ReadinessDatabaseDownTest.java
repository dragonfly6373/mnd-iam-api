package com.mnd.iam.health;

import static org.assertj.core.api.Assertions.assertThat;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import java.time.Duration;
import java.util.Properties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.availability.ApplicationAvailabilityBean;
import org.springframework.boot.availability.AvailabilityChangeEvent;
import org.springframework.boot.availability.ReadinessState;
import org.springframework.context.support.GenericApplicationContext;
import org.springframework.core.env.PropertiesPropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * E06-T04: with the database down, readiness answers {@code 503} within a probe timeout. The pool setting is the one
 * of {@code application.properties} (resolved with its default), against a port nothing listens on.
 */
class ReadinessDatabaseDownTest {

  @Test
  void readinessAnswers503WithinFiveSecondsWhenThePostgresPortIsClosed() throws Exception {
    Properties main = new Properties();
    try (var in = new ClassPathResource("application.properties").getInputStream()) {
      main.load(in);
    }
    StandardEnvironment env = new StandardEnvironment();
    env.getPropertySources().addFirst(new PropertiesPropertySource("main", main));
    long timeoutMs = Long.parseLong(env.getProperty("spring.datasource.hikari.connection-timeout"));
    assertThat(timeoutMs).isBetween(1000L, 4000L);

    HikariConfig config = new HikariConfig();
    config.setJdbcUrl("jdbc:postgresql://127.0.0.1:1/iam_db");
    config.setUsername("iam");
    config.setPassword("x");
    config.setConnectionTimeout(timeoutMs);
    config.setInitializationFailTimeout(-1);
    try (HikariDataSource ds = new HikariDataSource(config); GenericApplicationContext context = new GenericApplicationContext()) {
      context.refresh();
      ApplicationAvailabilityBean availability = new ApplicationAvailabilityBean();
      availability.onApplicationEvent(new AvailabilityChangeEvent<>(context, ReadinessState.ACCEPTING_TRAFFIC));
      HealthController controller = new HealthController(availability, new JdbcTemplate(ds));

      long start = System.nanoTime();
      var response = controller.readiness();
      Duration took = Duration.ofNanos(System.nanoTime() - start);

      assertThat(response.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
      assertThat(took).isLessThan(Duration.ofSeconds(5));
    }
  }
}
