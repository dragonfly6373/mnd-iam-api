package com.mnd.iam.domain.mfa.service;

import com.mnd.iam.domain.mfa.model.OtpDeliveryOutbox;
import com.mnd.iam.domain.mfa.repository.AuthOtpChallengeRepository;
import com.mnd.iam.domain.mfa.repository.OtpDeliveryOutboxRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Restart safety of the OTP outbox (E04-T02): a {@code PENDING} row older than the delivery limit means the process
 * stopped between writing the challenge and recording the outcome. The code is gone with the process, so the row is
 * {@code ABANDONED} and its challenge is soft-deleted (it still counts toward the limits); the person asks again.
 * {@code iam.scheduling.enabled=false} turns the schedule off (tests call {@link #sweep()}).
 */
@Component
public class OtpOutboxSweepJob {

  private static final Logger log = LoggerFactory.getLogger(OtpOutboxSweepJob.class);
  static final Duration STALE_AFTER = Duration.ofMinutes(2);

  private final OtpDeliveryOutboxRepository outbox;
  private final AuthOtpChallengeRepository challenges;
  private final Clock clock;

  @Autowired
  OtpOutboxSweepJob(OtpDeliveryOutboxRepository outbox, AuthOtpChallengeRepository challenges) {
    this(outbox, challenges, Clock.systemUTC());
  }

  OtpOutboxSweepJob(OtpDeliveryOutboxRepository outbox, AuthOtpChallengeRepository challenges, Clock clock) {
    this.outbox = outbox;
    this.challenges = challenges;
    this.clock = clock;
  }

  @Scheduled(fixedDelayString = "${iam.otp.outbox-sweep-delay:PT1M}", initialDelayString = "${iam.otp.outbox-sweep-delay:PT1M}")
  @Transactional
  public int sweep() {
    OffsetDateTime now = OffsetDateTime.now(clock);
    int abandoned = 0;
    for (OtpDeliveryOutbox row : outbox.findAllByStatusAndCreatedAtBefore(OtpDeliveryOutbox.PENDING, now.minus(STALE_AFTER))) {
      row.markAbandoned();
      outbox.save(row);
      challenges.findById(row.getChallengeId()).ifPresent(challenge -> {
        challenge.setDeletedAt(now);
        challenges.save(challenge);
      });
      abandoned++;
    }
    if (abandoned > 0) {
      // Data lost in the sense that a person's code never arrived: an operator-relevant signal (CONTEXT §1).
      log.warn("mfa.otp.outbox.abandoned count={}", abandoned);
    } else {
      log.debug("mfa.otp.outbox.swept abandoned=0");
    }
    return abandoned;
  }
}
