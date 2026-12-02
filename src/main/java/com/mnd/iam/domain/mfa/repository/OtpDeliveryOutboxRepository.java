package com.mnd.iam.domain.mfa.repository;

import com.mnd.iam.domain.mfa.model.OtpDeliveryOutbox;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface OtpDeliveryOutboxRepository extends JpaRepository<OtpDeliveryOutbox, String> {

  Optional<OtpDeliveryOutbox> findByChallengeId(String challengeId);

  List<OtpDeliveryOutbox> findAllByStatusAndCreatedAtBefore(String status, OffsetDateTime before);
}
