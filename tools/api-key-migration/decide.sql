-- One decision per staged key (E07-T08). Reads migration.store_api_key and migration.store_user_email.
-- Mapping key: the staff email (lower(trim)), exactly one active IAM user whose auth_identity is active.
CREATE TEMP TABLE key_decision ON COMMIT DROP AS
WITH iam_match AS (
  SELECT lower(btrim(u.email)) AS email_key,
         count(*)                                                        AS candidates,
         count(*) FILTER (WHERE u.deleted_at IS NULL AND ai.deleted_at IS NULL) AS active_count,
         min(u.id) FILTER (WHERE u.deleted_at IS NULL AND ai.deleted_at IS NULL) AS active_id
  FROM public."user" u
  LEFT JOIN public.auth_identity ai ON ai.id = u.id
  GROUP BY 1
),
step AS (
  SELECT k.id, k.type,
         EXISTS (SELECT 1 FROM public.api_key a WHERE a.id = k.id) AS present,
         (k.revoked_at IS NOT NULL OR k.deleted_at IS NOT NULL)    AS closed,
         EXISTS (SELECT 1 FROM public.auth_identity i WHERE i.id = k.created_by AND i.deleted_at IS NULL) AS iam_creator,
         su.store_user_id IS NOT NULL AS has_store_user,
         m.candidates, m.active_count, m.active_id
  FROM migration.store_api_key k
  LEFT JOIN migration.store_user_email su ON su.store_user_id = k.created_by
  LEFT JOIN iam_match m ON m.email_key = lower(btrim(su.email))
)
SELECT id, type,
  CASE
    WHEN present THEN 'already-present'
    WHEN closed THEN 'carried-over'
    WHEN iam_creator THEN 'already-iam'
    WHEN NOT has_store_user THEN 'unmapped'
    WHEN candidates IS NULL THEN 'unmapped'
    WHEN active_count = 1 THEN 'mapped'
    WHEN active_count > 1 THEN 'unmapped'
    ELSE 'unmapped'
  END AS decision,
  CASE
    WHEN present OR closed OR iam_creator THEN NULL
    WHEN NOT has_store_user THEN 'noStoreUser'
    WHEN candidates IS NULL THEN 'noIamIdentity'
    WHEN active_count = 1 THEN NULL
    WHEN active_count > 1 THEN 'ambiguousEmail'
    ELSE 'iamIdentityInactive'
  END AS reason,
  active_id AS iam_identity_id
FROM step;
