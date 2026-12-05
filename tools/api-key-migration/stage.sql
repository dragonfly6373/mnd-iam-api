-- Staging tables of the API-key migration (E07-T08). Same columns as api_key; no foreign keys.
CREATE SCHEMA IF NOT EXISTS migration;
CREATE TABLE IF NOT EXISTS migration.store_api_key (LIKE public.api_key INCLUDING DEFAULTS INCLUDING CONSTRAINTS);
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'migration.store_api_key'::regclass AND contype = 'p') THEN
    ALTER TABLE migration.store_api_key ADD PRIMARY KEY (id);
  END IF;
END $$;
-- Only ids and emails of store-api's active users; no hashes.
CREATE TABLE IF NOT EXISTS migration.store_user_email (
  store_user_id text PRIMARY KEY,
  email text NOT NULL
);
