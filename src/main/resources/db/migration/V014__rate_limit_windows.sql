-- E06-T03: fixed-window counters for the request limits (ADR-001 D17: PostgreSQL only). The subject is a digest.
CREATE TABLE rate_limit_window (
    rule text NOT NULL,
    subject text NOT NULL,
    window_start timestamp with time zone NOT NULL,
    hits integer NOT NULL,
    CONSTRAINT rate_limit_window_pkey PRIMARY KEY (rule, subject, window_start)
);

CREATE INDEX idx_rate_limit_window_start ON rate_limit_window USING btree (window_start);
