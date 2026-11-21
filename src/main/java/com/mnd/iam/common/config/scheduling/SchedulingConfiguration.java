package com.mnd.iam.common.config.scheduling;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Turns on {@code @Scheduled} workers (ADR-001 D17: database-backed, no job-locking library; first
 * user E03-T02). {@code iam.scheduling.enabled=false} turns them off, as the tests do so that
 * workers never change shared test data while a test runs; tests call the workers directly.
 */
@Configuration(proxyBeanMethods = false)
@EnableScheduling
@ConditionalOnProperty(name = "iam.scheduling.enabled", havingValue = "true", matchIfMissing = true)
public class SchedulingConfiguration {}
