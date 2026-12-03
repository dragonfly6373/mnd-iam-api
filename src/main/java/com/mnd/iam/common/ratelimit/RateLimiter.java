package com.mnd.iam.common.ratelimit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Fixed-window counters in PostgreSQL (ADR-001 D17, E06-T03). One atomic {@code INSERT ... ON CONFLICT DO UPDATE ...
 * RETURNING} per call, with the window taken from the database clock, so any number of instances sharing the database
 * share one count and never disagree about the window. The subject (an address) is stored only as a SHA-256 digest.
 */
public class RateLimiter {

  /** The decision for one call: the count in the current window and the seconds until that window ends. */
  public record Decision(boolean allowed, int hits, long retryAfterSeconds) {}

  private static final String HIT = """
      INSERT INTO rate_limit_window (rule, subject, window_start, hits)
      VALUES (?, ?, to_timestamp((floor(extract(epoch FROM clock_timestamp()) / ?::bigint) * ?::bigint)::double precision), 1)
      ON CONFLICT (rule, subject, window_start) DO UPDATE SET hits = rate_limit_window.hits + 1
      RETURNING hits, GREATEST(1, (extract(epoch FROM window_start) + ?::bigint - extract(epoch FROM clock_timestamp()))::bigint)
      """;

  private final JdbcTemplate jdbc;

  public RateLimiter(JdbcTemplate jdbc) {
    this.jdbc = jdbc;
  }

  /** Counts one hit of {@code subject} against {@code rule} and says whether it is within {@code limit} per window. */
  public Decision hit(String rule, String subject, int limit, long windowSeconds) {
    return jdbc.queryForObject(HIT, (rs, row) -> new Decision(rs.getInt(1) <= limit, rs.getInt(1), rs.getLong(2)),
        rule, digest(subject), windowSeconds, windowSeconds, windowSeconds);
  }

  /** Removes windows older than {@code retentionSeconds}; returns how many rows went. */
  public int purge(long retentionSeconds) {
    return jdbc.update("DELETE FROM rate_limit_window WHERE window_start < now() - make_interval(secs => ?)", retentionSeconds);
  }

  /** The stored and logged form of a subject: first 16 hex characters of its SHA-256. */
  public static String digest(String subject) {
    try {
      byte[] hash = MessageDigest.getInstance("SHA-256").digest(subject.getBytes(StandardCharsets.UTF_8));
      return HexFormat.of().formatHex(hash, 0, 8);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
