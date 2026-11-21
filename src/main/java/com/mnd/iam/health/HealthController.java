package com.mnd.iam.health;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.availability.ApplicationAvailability;
import org.springframework.boot.availability.LivenessState;
import org.springframework.boot.availability.ReadinessState;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Health probes, with the same routes and bodies as mnd-store-api. Independent of domain services
 * (CONTEXT §1): readiness checks only the application state and the database.
 *
 * <ul>
 *   <li>{@code GET /health}: {@code ok} while the process serves HTTP.
 *   <li>{@code GET /health/liveness}: {@code 503} when Spring Boot marks the application broken.
 *   <li>{@code GET /health/readiness}: {@code 503} while not accepting traffic or when PostgreSQL
 *       does not answer.
 * </ul>
 */
@RestController
@RequestMapping("/health")
public class HealthController {

  private static final Logger log = LoggerFactory.getLogger(HealthController.class);

  private final ApplicationAvailability applicationAvailability;
  private final JdbcTemplate jdbcTemplate;

  public HealthController(ApplicationAvailability applicationAvailability, JdbcTemplate jdbcTemplate) {
    this.applicationAvailability = applicationAvailability;
    this.jdbcTemplate = jdbcTemplate;
  }

  @GetMapping
  public String health() {
    log.debug("health.requested");
    return "ok";
  }

  @GetMapping("/liveness")
  public ResponseEntity<String> liveness() {
    LivenessState state = applicationAvailability.getLivenessState();
    if (state == LivenessState.CORRECT) {
      log.debug("health.liveness.ok");
      return ResponseEntity.ok("ok");
    }
    log.error("health.liveness.broken state={}", state);
    return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body("unhealthy");
  }

  @GetMapping("/readiness")
  public ResponseEntity<String> readiness() {
    ReadinessState state = applicationAvailability.getReadinessState();
    if (state != ReadinessState.ACCEPTING_TRAFFIC) {
      log.info("health.readiness.not_ready state={}", state);
      return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body("not ready");
    }
    try {
      jdbcTemplate.execute("SELECT 1");
      log.debug("health.readiness.ok");
      return ResponseEntity.ok("ready");
    } catch (DataAccessException exception) {
      log.warn("health.readiness.database_unavailable type={}", exception.getClass().getSimpleName());
      return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body("not ready");
    }
  }
}
