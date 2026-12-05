-- Report (ids and reasons only: no token, salt, digest, redacted value or email) and the guarded import.
SELECT count(*) FILTER (WHERE decision = 'unmapped') AS unmapped_n,
       count(*) FILTER (WHERE decision = 'unmapped') > 0 AS has_unmapped,
       count(*) AS total_n,
       count(*) FILTER (WHERE decision = 'already-present') AS present_n,
       count(*) FILTER (WHERE decision = 'carried-over') AS carried_n,
       count(*) FILTER (WHERE decision = 'already-iam') AS iam_n,
       count(*) FILTER (WHERE decision = 'mapped') AS mapped_n
FROM key_decision \gset

\echo REPORT keys=:total_n already-present=:present_n carried-over=:carried_n already-iam=:iam_n mapped=:mapped_n unmapped=:unmapped_n
\pset tuples_only on
SELECT 'UNMAPPED id=' || id || ' type=' || type || ' reason=' || reason
FROM key_decision WHERE decision = 'unmapped' ORDER BY id;
\pset tuples_only off

SELECT (NOT :'dry_run'::boolean AND (NOT :'has_unmapped'::boolean OR :'skip_unmapped'::boolean)) AS do_write \gset

\if :do_write
  WITH ins AS (
    INSERT INTO public.api_key (id, token, salt, redacted, title, type, last_used_at, created_by, created_at,
                                revoked_by, revoked_at, updated_at, deleted_at)
    SELECT k.id, k.token, k.salt, k.redacted, k.title, k.type, k.last_used_at,
           CASE WHEN d.decision = 'mapped' THEN d.iam_identity_id ELSE k.created_by END,
           k.created_at, k.revoked_by, k.revoked_at, k.updated_at, k.deleted_at
    FROM migration.store_api_key k JOIN key_decision d ON d.id = k.id
    WHERE d.decision IN ('mapped', 'already-iam', 'carried-over')
    ON CONFLICT (id) DO NOTHING
    RETURNING 1)
  SELECT count(*) AS imported_n FROM ins \gset
  COMMIT;
\else
  ROLLBACK;
  \set imported_n 0
\endif

\if :has_unmapped
  \if :skip_unmapped
    \echo EXIT=0
  \else
    \echo EXIT=2
  \endif
\else
  \echo EXIT=0
\endif
\echo SUMMARY dryRun=:dry_run skipUnmapped=:skip_unmapped imported=:imported_n skipped=:unmapped_n
